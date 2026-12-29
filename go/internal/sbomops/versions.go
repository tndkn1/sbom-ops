package sbomops

// sbomops 自身の版、syft / trivy の現行の版と GitHub Releases にある最新の版、trivy の脆弱性 DB の版を調べる
// (run の開始時のログ・通知・`versions` で表示)。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Version は Python 版の __version__ と同じ (spec/cases/versions.json で確かめる)。
const Version = "0.2.0"

// ビルド時に -ldflags "-X github.com/tndkn1/sbom-ops/go/internal/sbomops.buildCommit=... -X ...buildDate=..."
// で埋め込む。なければ表示しない。
var buildCommit, buildDate string

const selfRepo = "tndkn1/sbom-ops"

var (
	anyTag  = regexp.MustCompile(`^v?(.+)$`)
	selfTag = regexp.MustCompile(`^v([0-9]+\.[0-9]+\.[0-9]+)$`) // ほかの形のタグは比べられないので、更新ありにしない
)

type toolInfo struct {
	name, repo string
	key        string // `<tool> version` の JSON で版が入っているキー
}

var versionTools = []toolInfo{
	{"syft", "anchore/syft", "version"},
	{"trivy", "aquasecurity/trivy", "Version"},
}

// logVersionDetail は失敗の詳細をログにだけ残す。戻り値の理由は通知に載るので、URL や実行パスを含めない。
func logVersionDetail(what string, err error) {
	logInfo("tools: %s: %s", what, truncRunes(stripURLs(err.Error()), 200))
}

// versionArgs は版を JSON で出す引数。trivy は DB の情報も出すように cache-dir を渡す。
func versionArgs(cfg *Config, name string) []string {
	if name == "syft" {
		return []string{"version", "-o", "json"}
	}
	a := []string{"version"}
	if cfg.DataDir != "" {
		a = append(a, "--cache-dir", filepath.Join(cfg.DataDir, "trivy-cache"))
	}
	return append(a, "--format", "json")
}

var latestURL = "https://api.github.com/repos/%s/releases/latest"

// versionJSON は (`<tool> version` の JSON, 取れなかった理由) を返す。JSON が nil なら実行できなかった。
func versionJSON(cfg *Config, name string) (map[string]any, string) {
	exe, err := FindTool(cfg, name)
	if err != nil {
		return nil, "見つからない"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, versionArgs(cfg, name)...).Output()
	var m map[string]any
	if jerr := json.Unmarshal(out, &m); jerr != nil {
		if err == nil {
			err = jerr
		}
		logVersionDetail(name+" の版を読めない", err)
		return nil, "版を読めない"
	}
	if m == nil {
		return nil, "版を読めない"
	}
	return m, ""
}

// currentVersion は (版, 取れなかった理由) を返す。
func currentVersion(j map[string]any, jerr, key string) (string, string) {
	if j == nil {
		return "", jerr
	}
	v, _ := j[key].(string)
	if v == "" {
		return "", "版を読めない"
	}
	return strings.TrimPrefix(v, "v"), ""
}

// latestVersion は (版, 取れなかった理由) を返す。pattern はリリースのタグの形で、合わなければ取れなかったものとして扱う。
func latestVersion(repo string, pattern *regexp.Regexp) (string, string) {
	tag, err := func() (string, error) {
		req, err := http.NewRequest("GET", fmt.Sprintf(latestURL, repo), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("HTTP Error %d: %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		var r struct {
			TagName string `json:"tag_name"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			return "", err
		}
		return r.TagName, nil
	}()
	if err != nil {
		logVersionDetail(repo+" の最新の版を取得できない", err)
		return "", "取得できない"
	}
	m := pattern.FindStringSubmatch(tag)
	if m == nil {
		return "", "取得できない"
	}
	return m[1], ""
}

var versionNumRe = regexp.MustCompile(`^(\d+(?:\.\d+)*)`)

func versionKey(v string) []int {
	m := versionNumRe.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	var out []int
	for _, x := range strings.Split(m[1], ".") {
		n, _ := strconv.Atoi(x)
		out = append(out, n)
	}
	return out
}

// versionOutdated は cur が new より古いか (数字の部分を比べる。数字で始まらなければ文字列の不一致)。
func versionOutdated(cur, new string) bool {
	a, b := versionKey(cur), versionKey(new)
	if a == nil || b == nil {
		return cur != new
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// versionLine は (ログの水準 INFO|WARNING, 表示する文) を返す。
// built はビルド日時 (版の JSON にあるものだけ。trivy は出さない)。
func versionLine(name, cur, curErr, new, newErr string, checkLatest bool, built string) (string, string) {
	s := fmt.Sprintf("%s: 現行 %s", name, orQ(cur))
	if cur != "" && built != "" {
		s += " (ビルド " + trivyTS(built) + ")"
	}
	if cur == "" {
		s += " (" + curErr + ")"
	}
	level, part := latestPart(cur, new, newErr, checkLatest)
	return level, s + part
}

// latestPart は (ログの水準 INFO|WARNING, 最新の版の部分) を返す。
func latestPart(cur, new, newErr string, checkLatest bool) (string, string) {
	switch {
	case !checkLatest:
		return "INFO", " / 最新 - (tools.check_latest: false)"
	case new == "":
		return "INFO", " / 最新 ? (" + newErr + ")"
	case cur != "" && versionOutdated(cur, new):
		return "WARNING", " / 最新 " + new + " (更新あり)"
	}
	return "INFO", " / 最新 " + new
}

func orQ(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

// trivyTS は trivy の時刻やビルド日時 (2026-12-15T13:08:55.247745082Z) を UTC の分までにする。読めなければそのまま返す。
func trivyTS(v any) string {
	s, _ := v.(string)
	if s == "" {
		return "?"
	}
	if len(s) < 16 || s[10] != 'T' {
		return s
	}
	t, ok := ParseISO(s)
	if !ok {
		return s
	}
	return fmtUTC(t)
}

// dbLine は trivy の脆弱性 DB の版 (スキーマ)・作成日時・取得日時。j は `trivy version` の JSON (nil は実行できない)。
func dbLine(j map[string]any) string {
	if j == nil {
		return "trivy DB: ? (trivy を実行できない)"
	}
	db, _ := j["VulnerabilityDB"].(map[string]any)
	if len(db) == 0 {
		return "trivy DB: なし (run で取得する)"
	}
	v := "?"
	if x, ok := db["Version"]; ok && x != nil && x != "" {
		v = fmt.Sprint(x)
	}
	return fmt.Sprintf("trivy DB: v%s / 作成 %s / 取得 %s", v, trivyTS(db["UpdatedAt"]), trivyTS(db["DownloadedAt"]))
}

// selfLine は sbomops 自身の版。コミットとビルド日時は、ビルド時に埋め込まれたものだけ出す。
func selfLine(version, impl, commit, built string) string {
	s := fmt.Sprintf("sbomops: %s (%s 版)", version, impl)
	if commit != "" {
		s += " / コミット " + truncRunes(commit, 7)
	}
	if built != "" {
		s += " / ビルド " + trivyTS(built)
	}
	return s
}

func selfText() string { return selfLine(Version, "Go", buildCommit, buildDate) }

// selfReport は (ログの水準, sbomops 自身の版と最新のリリース) を返す。知らせるだけで、更新はしない (ADR 0019)。
func selfReport(checkLatest bool) (string, string) {
	var new, newErr string
	if checkLatest {
		new, newErr = latestVersion(selfRepo, selfTag)
	}
	level, part := latestPart(Version, new, newErr, checkLatest)
	return level, selfText() + part
}

// dbReport は今の trivy の脆弱性 DB の表示。
func dbReport(cfg *Config) string {
	j, _ := versionJSON(cfg, "trivy")
	return dbLine(j)
}

// VersionReport は sbomops 自身・syft・trivy・trivy の脆弱性 DB の順に (水準, 文) を返す。
func VersionReport(cfg *Config) [][2]string {
	check := bool(cfg.Tools.CheckLatest)
	level, self := selfReport(check)
	out := [][2]string{{level, self}}
	var trivyJSON map[string]any
	for _, t := range versionTools {
		j, jerr := versionJSON(cfg, t.name)
		if t.name == "trivy" {
			trivyJSON = j
		}
		cur, cerr := currentVersion(j, jerr, t.key)
		var nv, nerr string
		if check {
			nv, nerr = latestVersion(t.repo, anyTag)
		}
		built, _ := j["buildDate"].(string)
		lv, msg := versionLine(t.name, cur, cerr, nv, nerr, check, built)
		out = append(out, [2]string{lv, msg})
	}
	return append(out, [2]string{"INFO", dbLine(trivyJSON)})
}

// runVersions は通知に載せる版。DB は run の途中で更新されるので分けて持つ。
type runVersions struct {
	tools []string
	db    string
}

// logVersions は sbomops・syft・trivy・脆弱性 DB の版をログに出し、通知用に返す。
func logVersions(cfg *Config) runVersions {
	var v runVersions
	rep := VersionReport(cfg)
	for i, x := range rep {
		if i == len(rep)-1 {
			v.db = x[1]
		} else {
			v.tools = append(v.tools, x[1])
		}
		if x[0] == "WARNING" {
			logWarn("tools: %s", x[1])
		} else {
			logInfo("tools: %s", x[1])
		}
	}
	return v
}
