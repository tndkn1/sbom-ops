package sbomops

// syft / trivy の現行の版と GitHub Releases にある最新の版、trivy の脆弱性 DB の版を調べる
// (run の開始時と `versions` で表示)。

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

type toolInfo struct {
	name, repo string
	key        string // `<tool> version` の JSON で版が入っているキー
}

var versionTools = []toolInfo{
	{"syft", "anchore/syft", "version"},
	{"trivy", "aquasecurity/trivy", "Version"},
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
		return nil, "版を読めない: " + truncRunes(err.Error(), 100)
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

// latestVersion は (版, 取れなかった理由) を返す。
func latestVersion(repo string) (string, string) {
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
		return "", "取得できない: " + truncRunes(err.Error(), 100)
	}
	if tag == "" {
		return "", "取得できない"
	}
	return strings.TrimPrefix(tag, "v"), ""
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
func versionLine(name, cur, curErr, new, newErr string, checkLatest bool) (string, string) {
	s := fmt.Sprintf("%s: 現行 %s", name, orQ(cur))
	if cur == "" {
		s += " (" + curErr + ")"
	}
	if !checkLatest {
		return "INFO", s + " / 最新 - (tools.check_latest: false)"
	}
	s += " / 最新 " + orQ(new)
	if new == "" {
		return "INFO", s + " (" + newErr + ")"
	}
	if cur != "" && versionOutdated(cur, new) {
		return "WARNING", s + " (更新あり)"
	}
	return "INFO", s
}

func orQ(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

// trivyTS は trivy の時刻 (2026-12-15T13:08:55.247745082Z) を分までにする。
func trivyTS(v any) string {
	s, _ := v.(string)
	if s == "" {
		return "?"
	}
	if len(s) >= 16 && s[10] == 'T' {
		out := s[:10] + " " + s[11:16]
		if strings.HasSuffix(s, "Z") {
			out += " UTC"
		}
		return out
	}
	return s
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

// dbReport は今の trivy の脆弱性 DB の表示。
func dbReport(cfg *Config) string {
	j, _ := versionJSON(cfg, "trivy")
	return dbLine(j)
}

// VersionReport は syft / trivy それぞれと trivy の脆弱性 DB の (水準, 文) を返す。
func VersionReport(cfg *Config) [][2]string {
	check := bool(cfg.Tools.CheckLatest)
	var out [][2]string
	var trivyJSON map[string]any
	for _, t := range versionTools {
		j, jerr := versionJSON(cfg, t.name)
		if t.name == "trivy" {
			trivyJSON = j
		}
		cur, cerr := currentVersion(j, jerr, t.key)
		var nv, nerr string
		if check {
			nv, nerr = latestVersion(t.repo)
		}
		lv, msg := versionLine(t.name, cur, cerr, nv, nerr, check)
		out = append(out, [2]string{lv, msg})
	}
	return append(out, [2]string{"INFO", dbLine(trivyJSON)})
}

// logVersions は syft / trivy の現行と最新の版をログに出す。
func logVersions(cfg *Config) {
	for _, x := range VersionReport(cfg) {
		if x[0] == "WARNING" {
			logWarn("tools: %s", x[1])
		} else {
			logInfo("tools: %s", x[1])
		}
	}
}
