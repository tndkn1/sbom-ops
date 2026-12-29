package sbomops

// SBOM と照合結果の一覧を Markdown にする (docs/adr/0020)。状態 DB と保存済みの SBOM を読むだけで、スキャンや照合はしない。

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const maxPlaces = 5 // 1 行に出す場所の数

var (
	mdSpace = regexp.MustCompile(`[\x00-\x20\x7f-\x{a0}\x{2028}\x{2029}]+`)
	mdURL   = regexp.MustCompile(`\Ahttps?://[A-Za-z0-9._~:/?#@!$&'*+,;=%-]+\z`)
	mdMeta  = regexp.MustCompile("[\\\\`*_\\[\\]<>|~&]")
)

// ReportOptions は report コマンドの指定。
type ReportOptions struct {
	All        bool   // ノイズ・受容・通知条件外の検出も含める
	Unit       string // 対象の絞り込み (* 可)
	NoPackages bool   // 対象ごとのパッケージの一覧を省く
}

// mdClean は改行・制御文字で表が崩れないように 1 行にする。
func mdClean(s string) string {
	return strings.Trim(mdSpace.ReplaceAllString(s, " "), " ")
}

// mdCode は表の中のコード。中の HTML・リンク・@メンションは効かない。
func mdCode(s string) string {
	s = strings.NewReplacer("`", "'", "|", `\|`).Replace(mdClean(s))
	if s == "" {
		return "-"
	}
	return "`" + s + "`"
}

func mdText(s string) string {
	s = mdMeta.ReplaceAllString(mdClean(s), `\$0`)
	if s == "" {
		return "-"
	}
	return s
}

func mdTime(s string) string {
	t, ok := ParseISO(s)
	if !ok {
		return "-"
	}
	return fmtUTC(t)
}

// mdTable の right は右寄せにし始める列の番号 (そこから数の列が続く)。後ろまで左寄せなら len(head)。
func mdTable(head []string, rows [][]string, right int) []string {
	sep := "|"
	for i := range head {
		if i >= right {
			sep += "---:|"
		} else {
			sep += "---|"
		}
	}
	out := []string{"| " + strings.Join(head, " | ") + " |", sep}
	for _, r := range rows {
		out = append(out, "| "+strings.Join(r, " | ")+" |")
	}
	return append(out, "")
}

type sbomPackage struct{ name, version, kind string }

// sbomPackages は SBOM の (名前, 版, 種類) を重複なしで返す。
func sbomPackages(path string) ([]sbomPackage, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bom struct {
		Components []struct {
			Type       string `json:"type"`
			Group      string `json:"group"`
			Name       string `json:"name"`
			Version    string `json:"version"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &bom); err != nil {
		return nil, err
	}
	seen := map[sbomPackage]bool{}
	var out []sbomPackage
	for _, c := range bom.Components {
		if c.Type == "file" || c.Type == "operating-system" { // パッケージではない component
			continue
		}
		p := sbomPackage{name: c.Name, version: c.Version}
		if c.Group != "" {
			p.name = c.Group + ":" + c.Name
		}
		for _, x := range c.Properties {
			if x.Name == "syft:package:type" {
				p.kind = x.Value
				break
			}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.name != b.name {
			return a.name < b.name
		}
		if a.version != b.version {
			return a.version < b.version
		}
		return a.kind < b.kind
	})
	return out, nil
}

func reportSeverity(r *Finding) string {
	if contains(defaults.Severities, r.Severity) {
		return r.Severity
	}
	return "UNKNOWN"
}

func isActive(r *Finding) bool { return r.Class == "" || r.Class == "active" }

func isNotify(r *Finding) bool { return r.Eligible != 0 && isActive(r) }

func classText(r *Finding) string {
	switch {
	case !isActive(r):
		return mdCode(r.Class)
	case r.Eligible != 0:
		return "通知対象"
	}
	return "通知条件外"
}

func riskText(r *Finding) string {
	s := "-"
	if r.EPSS != nil {
		if *r.EPSS >= 0.01 {
			s = pyFixed2(*r.EPSS)
		} else {
			s = "0.01 未満"
		}
	}
	if r.KEV != 0 {
		return "**KEV** / " + s
	}
	return s
}

// vulnRows は同じ脆弱性・パッケージ・版 (と分類) を 1 行にまとめる。
func vulnRows(rows []*Finding, showClass bool) [][]string {
	groups := map[[5]string][]*Finding{}
	var order [][5]string
	for _, r := range rows {
		k := [5]string{r.VulnID, r.Pkg, r.Version, r.Fixed}
		if showClass {
			k[4] = classText(r)
		}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], r)
	}
	var out [][]string
	for _, k := range order {
		g := groups[k]
		r := g[0]
		id := mdText(r.VulnID)
		if mdURL.MatchString(r.URL) {
			id = "[" + id + "](" + r.URL + ")"
		}
		var places []string
		for i, x := range g {
			if i == maxPlaces {
				places = append(places, fmt.Sprintf("ほか %d か所", len(g)-maxPlaces))
				break
			}
			p := mdCode(x.Unit)
			if x.Location != "" {
				p += " " + mdCode(x.Location)
			}
			places = append(places, p)
		}
		fixed := "なし"
		if r.Fixed != "" {
			fixed = mdCode(r.Fixed)
		}
		row := []string{id, mdCode(r.Pkg), mdCode(r.Version), fixed, riskText(r)}
		if showClass {
			row = append(row, classText(r))
		}
		out = append(out, append(row, mdText(r.Title), strings.Join(places, "<br>")))
	}
	return out
}

func unitStatus(u *UnitState) string {
	var bad []string
	if u.LastScanStatus == "failed" {
		bad = append(bad, "スキャン")
	}
	if u.LastMatchStatus == "failed" {
		bad = append(bad, "照合")
	}
	if len(bad) == 0 {
		return "ok"
	}
	return strings.Join(bad, "・") + "失敗"
}

func filterFindings(rows []*Finding, ok func(*Finding) bool) []*Finding {
	var out []*Finding
	for _, r := range rows {
		if ok(r) {
			out = append(out, r)
		}
	}
	return out
}

// unitIDs は like (SQL の LIKE の形) に合う単位の ID を名前順で返す。
func (s *Store) unitIDs(like string) ([]string, error) {
	rows, err := s.DB.Query("SELECT id FROM units WHERE id LIKE ? ORDER BY id", like)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// lastFinishedRun は最後に終わった run。なければ nil。
func (s *Store) lastFinishedRun() (*RunRow, error) {
	rows, err := s.DB.Query("SELECT COALESCE(started, ''), COALESCE(result, '') FROM runs " +
		"WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	var r RunRow
	return &r, rows.Scan(&r.Started, &r.Result)
}

// RenderReport は一覧を Markdown で返す。
func RenderReport(st *Store, host string, now time.Time, o ReportOptions) (string, error) {
	like := "%"
	if o.Unit != "" {
		like = strings.ReplaceAll(o.Unit, "*", "%")
	}
	rows, err := st.QueryFindings("state='open' AND unit LIKE ?", like)
	if err != nil {
		return "", err
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Key < rows[j].Key })
	sort.SliceStable(rows, func(i, j int) bool { return sortLess(rows[i], rows[j], nil) })
	ids, err := st.unitIDs(like)
	if err != nil {
		return "", err
	}
	units, err := st.Units()
	if err != nil {
		return "", err
	}
	run, err := st.lastFinishedRun()
	if err != nil {
		return "", err
	}
	active := filterFindings(rows, isActive)
	shown := rows
	if !o.All {
		shown = filterFindings(rows, isNotify)
	}

	last := "-"
	if run != nil {
		last = mdTime(run.Started) + " (" + mdText(run.Result) + ")"
	}
	out := []string{"# SBOM と脆弱性の一覧: " + mdCode(host), "",
		"- 作成: " + fmtUTC(now),
		"- 最後の run: " + last,
		"- trivy DB: " + mdTime(st.GetMetaString("trivy_db_updated_at"))}
	if o.Unit != "" {
		out = append(out, "- 対象の絞り込み: "+mdCode(o.Unit))
	}

	out = append(out, "", "## 概要", "")
	var counts [][]string
	for _, sev := range append(append([]string{}, defaults.Severities...), "計") {
		var n, fixable, kev, notify int
		for _, r := range active {
			if sev != "計" && reportSeverity(r) != sev {
				continue
			}
			n++
			if r.Fixed != "" {
				fixable++
			}
			if r.KEV != 0 {
				kev++
			}
			if isNotify(r) {
				notify++
			}
		}
		counts = append(counts, []string{sev, fmt.Sprint(n), fmt.Sprint(fixable), fmt.Sprint(kev), fmt.Sprint(notify)})
	}
	out = append(out, mdTable([]string{"重大度", "未解消", "修正版あり", "KEV", "通知対象"}, counts, 1)...)
	out = append(out, fmt.Sprintf("件数は検出の数 (同じ脆弱性でも場所ごとに数える)。"+
		"ノイズ・受容に分類した %d 件は含まない。", len(rows)-len(active)), "")

	scope := "通知対象"
	if o.All {
		scope = "未解消のすべて"
	}
	out = append(out, fmt.Sprintf("## 脆弱性 (%s %d 件)", scope, len(shown)), "")
	if !o.All {
		out = append(out, "通知条件を満たすものだけを載せている。すべて見るには `--all` を付ける。", "")
	}
	if len(shown) == 0 {
		out = append(out, "該当なし", "")
	}
	head := []string{"ID", "パッケージ", "現行の版", "修正版", "KEV / EPSS"}
	if o.All {
		head = append(head, "分類")
	}
	head = append(head, "概要", "場所")
	for _, sev := range defaults.Severities {
		part := filterFindings(shown, func(r *Finding) bool { return reportSeverity(r) == sev })
		if len(part) > 0 {
			out = append(out, fmt.Sprintf("### %s (%d 件)", sev, len(part)), "")
			out = append(out, mdTable(head, vulnRows(part, o.All), len(head))...)
		}
	}

	out = append(out, fmt.Sprintf("## SBOM (%d 対象)", len(ids)), "")
	if len(ids) == 0 {
		return strings.Join(append(out, "該当なし", ""), "\n"), nil
	}
	var table [][]string
	var details, empty []string
	for _, id := range ids {
		u := units[id]
		n := "-"
		var pkgs []sbomPackage
		if u.SbomPath != "" {
			if pkgs, err = sbomPackages(u.SbomPath); err != nil {
				logWarn("SBOM を読めない: %s: %v", id, err)
				n = "読めない"
			} else {
				n = fmt.Sprint(len(pkgs))
			}
		}
		mine := filterFindings(active, func(r *Finding) bool { return r.Unit == id })
		if n == "0" && len(mine) == 0 && unitStatus(u) == "ok" {
			empty = append(empty, mdCode(id))
			continue
		}
		scanned := "-"
		if u.LastScanTS != 0 {
			scanned = fmtUTC(time.Unix(int64(u.LastScanTS), 0))
		}
		table = append(table, []string{mdCode(id), mdCode(u.Source), scanned, unitStatus(u), n,
			fmt.Sprint(len(mine)), fmt.Sprint(len(filterFindings(mine, isNotify)))})
		if o.NoPackages || len(pkgs) == 0 {
			continue
		}
		var list [][]string
		for _, p := range pkgs {
			list = append(list, []string{mdCode(p.name), mdCode(p.version), mdText(p.kind)})
		}
		details = append(details, fmt.Sprintf("### %s (%d パッケージ)", mdCode(id), len(pkgs)), "",
			"<details><summary>一覧を開く</summary>", "")
		details = append(details, mdTable([]string{"パッケージ", "版", "種類"}, list, 3)...)
		details = append(details, "</details>", "")
	}
	if len(table) > 0 {
		out = append(out, mdTable([]string{"対象", "スキャン元", "SBOM の作成", "状態", "パッケージ", "未解消", "通知対象"}, table, 4)...)
	}
	if len(empty) > 0 {
		out = append(out, fmt.Sprintf("パッケージが見つからなかった対象 (%d): %s", len(empty), strings.Join(empty, ", ")), "")
	}
	return strings.Join(append(out, details...), "\n"), nil
}
