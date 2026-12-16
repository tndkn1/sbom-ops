package sbomops

// syft / trivy の現行の版と、GitHub Releases にある最新の版を調べる (run の開始時と `versions` で表示)。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type toolInfo struct {
	name, repo string
	args       []string // 版を JSON で出す引数
	key        string   // その JSON で版が入っているキー
}

var versionTools = []toolInfo{
	{"syft", "anchore/syft", []string{"version", "-o", "json"}, "version"},
	{"trivy", "aquasecurity/trivy", []string{"version", "--format", "json"}, "Version"},
}

var latestURL = "https://api.github.com/repos/%s/releases/latest"

// currentVersion は (版, 取れなかった理由) を返す。
func currentVersion(cfg *Config, t toolInfo) (string, string) {
	exe, err := FindTool(cfg, t.name)
	if err != nil {
		return "", "見つからない"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, t.args...).Output()
	var m map[string]any
	if jerr := json.Unmarshal(out, &m); jerr != nil {
		if err == nil {
			err = jerr
		}
		return "", "版を読めない: " + truncRunes(err.Error(), 100)
	}
	v, _ := m[t.key].(string)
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

// VersionReport は syft / trivy それぞれの (水準, 文) を返す。
func VersionReport(cfg *Config) [][2]string {
	check := bool(cfg.Tools.CheckLatest)
	var out [][2]string
	for _, t := range versionTools {
		cur, cerr := currentVersion(cfg, t)
		var nv, nerr string
		if check {
			nv, nerr = latestVersion(t.repo)
		}
		lv, msg := versionLine(t.name, cur, cerr, nv, nerr, check)
		out = append(out, [2]string{lv, msg})
	}
	return out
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
