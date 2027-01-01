package sbomops

// ../../../spec/ の共通テストデータを Go 版で実行する (Python 版は tests/test_spec.py が同じデータを使う)。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var specDir = func() string {
	p, _ := filepath.Abs(filepath.Join("..", "..", "..", "spec"))
	return p
}()

func loadSpec(t *testing.T, rel string, out any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(specDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

func mergeAny(base, over map[string]any) map[string]any {
	if over == nil {
		return deepCopy(base).(map[string]any)
	}
	return merge(base, over)
}

func toJSONMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func fromMap(t *testing.T, m any, out any) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
}

func defaultPolicy(t *testing.T, over map[string]any) Policy {
	var p Policy
	base := defaults.Config["notify"].(map[string]any)["policy"].(map[string]any)
	fromMap(t, mergeAny(base, over), &p)
	return p
}

// ---------------------------------------------------------------- 既定値・スキーマ

func TestSpecDefaultsAndSchema(t *testing.T) {
	for _, pair := range [][2]string{{"defaults.json", "defaults.json"}, {"schema.sql", "schema.sql"}} {
		want, err := os.ReadFile(filepath.Join(specDir, pair[0]))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if string(want) != string(got) {
			t.Errorf("go/internal/sbomops/%s が spec/%s と違う (cp spec/%s go/internal/sbomops/ で更新)", pair[1], pair[0], pair[0])
		}
	}
}

// ---------------------------------------------------------------- util

func TestSpecUtil(t *testing.T) {
	var c map[string][][]any
	loadSpec(t, "cases/util.json", &c)
	for _, x := range c["parse_duration"] {
		got, err := ParseDuration(x[0])
		if x[1] == "error" {
			if err == nil {
				t.Errorf("ParseDuration(%v): エラーにならない", x[0])
			}
		} else if err != nil || float64(got) != x[1].(float64) {
			t.Errorf("ParseDuration(%v) = %v, %v; want %v", x[0], got, err, x[1])
		}
	}
	for _, x := range c["parse_size"] {
		got, err := ParseSize(x[0])
		if x[1] == "error" {
			if err == nil {
				t.Errorf("ParseSize(%v): エラーにならない", x[0])
			}
		} else if err != nil || float64(got) != x[1].(float64) {
			t.Errorf("ParseSize(%v) = %v, %v; want %v", x[0], got, err, x[1])
		}
	}
	for _, x := range c["fmt_duration"] {
		if got := FmtDuration(x[0].(float64)); got != x[1] {
			t.Errorf("FmtDuration(%v) = %q; want %q", x[0], got, x[1])
		}
	}
	for _, x := range c["safe_name"] {
		if got := SafeName(x[0].(string)); got != x[1] {
			t.Errorf("SafeName(%q) = %q; want %q", x[0], got, x[1])
		}
	}
	for _, x := range c["unique_names"] {
		var names, want []string
		fromMap(t, x[0], &names)
		fromMap(t, x[1], &want)
		if got := UniqueNames(names); !reflect.DeepEqual(got, want) {
			t.Errorf("UniqueNames(%q) = %q; want %q", names, got, want)
		}
	}
	for _, x := range c["parse_iso"] {
		tm, ok := ParseISO(x[0].(string))
		if !ok || abs(epoch(tm)-x[1].(float64)) > 1e-5 {
			t.Errorf("ParseISO(%q) = %v; want %v", x[0], epoch(tm), x[1])
		}
	}
	for _, x := range c["fnmatch"] {
		if got := fnmatch(x[0].(string), x[1].(string)); got != x[2].(bool) {
			t.Errorf("fnmatch(%q, %q) = %v", x[0], x[1], got)
		}
	}
	for _, x := range c["glob"] {
		var dirs, want []string
		fromMap(t, x[0], &dirs)
		fromMap(t, x[2], &want)
		d := t.TempDir()
		for _, n := range dirs {
			if err := os.MkdirAll(filepath.Join(d, n), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		got := []string{}
		for _, p := range pyGlob(d + "/" + x[1].(string)) {
			got = append(got, strings.TrimPrefix(p, d+"/"))
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("pyGlob(%q) = %q; want %q", x[1], got, want)
		}
	}
	for _, x := range c["excludes"] {
		var pats, want []string
		fromMap(t, x[1], &pats)
		fromMap(t, x[2], &want)
		if got := excludes(x[0].(string), pats); !reflect.DeepEqual(got, want) {
			t.Errorf("excludes(%q, %v) = %v; want %v", x[0], pats, got, want)
		}
	}
}

func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

// ---------------------------------------------------------------- policy

type policySpec struct {
	BaseRow  map[string]any `json:"base_row"`
	Eligible []struct {
		Row    map[string]any `json:"row"`
		Policy map[string]any `json:"policy"`
		Want   bool           `json:"want"`
	} `json:"eligible"`
	ShouldNotify struct {
		Now   string `json:"now"`
		Cases []struct {
			Row    map[string]any `json:"row"`
			Policy map[string]any `json:"policy"`
			Want   *string        `json:"want"`
		} `json:"cases"`
	} `json:"should_notify"`
	Sort struct {
		Rows           []map[string]any  `json:"rows"`
		Want           []string          `json:"want"`
		Assess         map[string]string `json:"assess"`
		WantWithAssess []string          `json:"want_with_assess"`
	} `json:"sort"`
	Classify struct {
		RunningKernel string         `json:"running_kernel"`
		Noise         map[string]any `json:"noise"`
		Today         string         `json:"today"`
		Accepts       string         `json:"accepts"`
		Cases         []struct {
			Row     map[string]any `json:"row"`
			Type    string         `json:"type"`
			Want    string         `json:"want"`
			Expired bool           `json:"expired"`
		} `json:"cases"`
	} `json:"classify"`
}

func (p *policySpec) row(t *testing.T, over map[string]any) *Finding {
	var f Finding
	fromMap(t, mergeAny(p.BaseRow, over), &f)
	return &f
}

// ---------------------------------------------------------------- versions

func TestSpecVersions(t *testing.T) {
	var c struct {
		Outdated [][]any `json:"outdated"`
		Line     []struct {
			Args []any    `json:"args"`
			Want []string `json:"want"`
		} `json:"line"`
		DBLine []struct {
			JSON  map[string]any `json:"json"`
			Want  string         `json:"want"`
			Slack string         `json:"slack"`
		} `json:"db_line"`
		Version  string `json:"version"`
		SelfLine []struct {
			Args [4]string `json:"args"`
			Want string    `json:"want"`
		} `json:"self_line"`
		SelfLatest []struct {
			Args []any     `json:"args"`
			Want [2]string `json:"want"`
		} `json:"self_latest"`
		Report []string `json:"report"`
	}
	loadSpec(t, "cases/versions.json", &c)
	for _, x := range c.DBLine {
		if got := dbLine(x.JSON); got != x.Want {
			t.Errorf("dbLine(%v) = %q; want %q", x.JSON, got, x.Want)
		}
		if got := addJST(dbLine(x.JSON)); x.Slack != "" && got != x.Slack {
			t.Errorf("Slack: dbLine(%v) = %q; want %q", x.JSON, got, x.Slack)
		}
	}
	for _, x := range c.Outdated {
		if got := versionOutdated(x[0].(string), x[1].(string)); got != x[2].(bool) {
			t.Errorf("versionOutdated(%q, %q) = %v", x[0], x[1], got)
		}
	}
	if Version != c.Version {
		t.Errorf("Version = %q; want %q", Version, c.Version)
	}
	for _, x := range c.SelfLine {
		if got := selfLine(x.Args[0], x.Args[1], x.Args[2], x.Args[3]); got != x.Want {
			t.Errorf("selfLine(%v) = %q; want %q", x.Args, got, x.Want)
		}
	}
	str := func(v any) string { s, _ := v.(string); return s }
	if len(c.SelfLatest) == 0 {
		t.Fatal("self_latest がない")
	}
	for _, x := range c.SelfLatest {
		a := x.Args
		if lv, s := latestPart(str(a[0]), str(a[1]), str(a[2]), a[3].(bool)); lv != x.Want[0] || s != x.Want[1] {
			t.Errorf("latestPart(%v) = %q, %q; want %q", a, lv, s, x.Want)
		}
	}
	for _, x := range c.Line {
		a := x.Args
		built := ""
		if len(a) > 6 {
			built = str(a[6])
		}
		lv, msg := versionLine(str(a[0]), str(a[1]), str(a[2]), str(a[3]), str(a[4]), a[5].(bool), built)
		if lv != x.Want[0] || msg != x.Want[1] {
			t.Errorf("versionLine(%v) = %q, %q; want %v", a, lv, msg, x.Want)
		}
	}
	saved := latestURL
	latestURL = "http://127.0.0.1:1/%s" // 呼ばれたら取得失敗になり、report が一致しない
	defer func() { latestURL = saved }()
	cfg := &Config{Tools: Tools{Syft: filepath.Join(specDir, "fake", "syft"), Trivy: filepath.Join(specDir, "fake", "trivy")}}
	var got []string
	for _, x := range VersionReport(cfg) {
		got = append(got, x[1])
	}
	// 先頭は sbomops 自身の版 (実装ごとに違う)
	if want := append([]string{selfText() + " / 最新 - (tools.check_latest: false)"}, c.Report...); !reflect.DeepEqual(got, want) {
		t.Errorf("VersionReport = %q; want %q", got, want)
	}
}

// 最新のリリースを調べ、vX.Y.Z の新しい版だけを更新ありにする。
func TestSelfUpdate(t *testing.T) {
	var c struct {
		SelfRelease []struct {
			Tag  any       `json:"tag"`
			Want [2]string `json:"want"`
		} `json:"self_release"`
	}
	loadSpec(t, "cases/versions.json", &c)
	if len(c.SelfRelease) == 0 {
		t.Fatal("self_release がない")
	}
	var asked string
	var tag any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		json.NewEncoder(w).Encode(map[string]any{"tag_name": tag})
	}))
	defer srv.Close()
	saved := latestURL
	latestURL = srv.URL + "/%s"
	defer func() { latestURL = saved }()
	for _, x := range c.SelfRelease {
		tag = x.Tag
		if lv, s := selfReport(true); lv != x.Want[0] || s != selfText()+x.Want[1] || asked != "/tndkn1/sbom-ops" {
			t.Errorf("tag %q: selfReport = %q, %q (問い合わせ先 %q); want %q", x.Tag, lv, s, asked, x.Want)
		}
	}
}

func TestStripURLs(t *testing.T) {
	var c struct {
		StripURLs [][2]string `json:"strip_urls"`
	}
	loadSpec(t, "cases/versions.json", &c)
	if len(c.StripURLs) == 0 {
		t.Fatal("strip_urls がない")
	}
	for _, x := range c.StripURLs {
		if got := stripURLs(x[0]); got != x[1] {
			t.Errorf("stripURLs(%q) = %q; want %q", x[0], got, x[1])
		}
	}
}

// 失敗の詳細 (URL・実行パス) を通知に載せない。ログには URL を伏せて残す。
func TestErrorDetailNotInSlack(t *testing.T) {
	var c struct {
		ReportFailed []string `json:"report_failed"`
	}
	loadSpec(t, "cases/versions.json", &c)
	savedURL, savedLog, savedOut := latestURL, logger, os.Stdout
	defer func() { latestURL, logger, os.Stdout = savedURL, savedLog, savedOut }()
	// 100 字で切る前に URL を伏せること
	latestURL = "http://127.0.0.1:1/" + strings.Repeat("x", 100) + "?token=DUMMYTOKEN&r=%s"
	var logs bytes.Buffer
	logger = log.New(&logs, "", 0)

	cfg := &Config{HostLabel: "h", Tools: Tools{Syft: "/nonexistent/DUMMYPATH/syft",
		Trivy: "/nonexistent/DUMMYPATH/trivy", CheckLatest: true}}
	cfg.Notify.Policy = defaultPolicy(t, nil)
	rp := &Report{Host: "h", Date: "2026-01-01"}
	attachRunInfo(cfg, rp, nil, newTimingMap(), nil, logVersions(cfg)) // run
	if want := append([]string{selfText() + " / 最新 ? (取得できない)"}, c.ReportFailed...); !reflect.DeepEqual(rp.Versions, want) {
		t.Errorf("versions = %q; want %q", rp.Versions, want)
	}
	n := &SlackNotifier{Cfg: cfg.Notify.Slack, Policy: cfg.Notify.Policy}
	runPayload, err := json.Marshal(n.Render(rp))
	if err != nil {
		t.Fatal(err)
	}

	f, err := os.Create(filepath.Join(t.TempDir(), "out")) // test-notify
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	os.Stdout = f
	rc, err := cmdTestNotify(cfg, []string{"--dry-run"}, io.Discard)
	os.Stdout = savedOut
	if rc != 0 || err != nil {
		t.Fatalf("test-notify = %d, %v", rc, err)
	}
	testPayload, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{string(runPayload), string(testPayload)} {
		if !strings.Contains(p, "版を読めない") || strings.Contains(p, "DUMMY") {
			t.Errorf("payload = %s", p)
		}
	}
	text := logs.String()
	if strings.Contains(text, "DUMMYTOKEN") || !strings.Contains(text, "http://***") || !strings.Contains(text, "DUMMYPATH") {
		t.Errorf("log = %s", text)
	}
}

// 送信の失敗はログに出るので、Webhook の URL (秘密) をエラーの文に含めない。
func TestWebhookURLNotInError(t *testing.T) {
	const path = "/services/T0/B0/DUMMYTOKEN"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "no route: %s", r.URL.Path)
	}))
	defer srv.Close()
	n := &SlackNotifier{Cfg: SlackCfg{WebhookEnv: "TEST_WEBHOOK"}, Policy: defaultPolicy(t, nil)}
	for _, x := range [][2]string{
		{"http://127.0.0.1:1" + path, "refused"},                    // つながらない
		{"hooks.example" + path, "unsupported protocol scheme"},     // スキームがない
		{"http://127.0.0.1:1" + path + "\x7f", "control character"}, // 制御文字が混じっている
		{srv.URL + path, "Slack 応答: 200 no route"},
	} {
		t.Setenv("TEST_WEBHOOK", x[0])
		err := n.Send(&Report{Host: "h", Date: "2026-01-01"}, false)
		if err == nil || !strings.Contains(err.Error(), x[1]) || strings.Contains(err.Error(), "DUMMYTOKEN") {
			t.Errorf("Send(%q) = %v; want %q", x[0], err, x[1])
		}
	}
}

func TestSpecPolicy(t *testing.T) {
	var p policySpec
	loadSpec(t, "cases/policy.json", &p)
	for i, x := range p.Eligible {
		if got := Eligible(p.row(t, x.Row), defaultPolicy(t, x.Policy)); got != x.Want {
			t.Errorf("eligible[%d] %v %v = %v", i, x.Row, x.Policy, got)
		}
	}
	now, _ := ParseISO(p.ShouldNotify.Now)
	for i, x := range p.ShouldNotify.Cases {
		want := ""
		if x.Want != nil {
			want = *x.Want
		}
		if got := ShouldNotify(p.row(t, x.Row), defaultPolicy(t, x.Policy), now); got != want {
			t.Errorf("should_notify[%d] %v %v = %q; want %q", i, x.Row, x.Policy, got, want)
		}
	}
	sortIDs := func(asm map[string]*Assessment) []string {
		var rows []*Finding
		for _, r := range p.Sort.Rows {
			rows = append(rows, p.row(t, r))
		}
		sort.SliceStable(rows, func(i, j int) bool { return sortLess(rows[i], rows[j], asm) })
		var ids []string
		for _, r := range rows {
			ids = append(ids, r.VulnID)
		}
		return ids
	}
	if got := sortIDs(nil); !reflect.DeepEqual(got, p.Sort.Want) {
		t.Errorf("sort = %v; want %v", got, p.Sort.Want)
	}
	asm := map[string]*Assessment{}
	for k, v := range p.Sort.Assess {
		asm[k] = &Assessment{Key: k, Priority: v}
	}
	if got := sortIDs(asm); !reflect.DeepEqual(got, p.Sort.WantWithAssess) {
		t.Errorf("sort (assess) = %v; want %v", got, p.Sort.WantWithAssess)
	}

	c := p.Classify
	d := t.TempDir()
	acc := filepath.Join(d, "accepted.tsv")
	os.WriteFile(acc, []byte(c.Accepts), 0o644)
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	fromMap(t, mergeAny(toJSONMap(t, cfg.Noise), c.Noise), &cfg.Noise)
	cfg.Notify.SuppressFile = acc
	old := runningKernel
	runningKernel = func() string { return c.RunningKernel }
	defer func() { runningKernel = old }()
	cls, err := NewClassifier(cfg, c.Today)
	if err != nil {
		t.Fatal(err)
	}
	for i, x := range c.Cases {
		cls.ExpiredAccepts = nil
		if got := cls.Classify(p.row(t, x.Row), x.Type); got != x.Want {
			t.Errorf("classify[%d] %v (%s) = %q; want %q", i, x.Row, x.Type, got, x.Want)
		}
		if (len(cls.ExpiredAccepts) > 0) != x.Expired {
			t.Errorf("classify[%d]: expired = %v", i, cls.ExpiredAccepts)
		}
	}
}

// ---------------------------------------------------------------- config

func lookupPath(v any, path string) (any, bool) {
	for _, k := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[k]; !ok {
				return nil, false
			}
		case []any:
			var i int
			fmt.Sscan(k, &i)
			if i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

func TestSpecConfig(t *testing.T) {
	var c struct {
		Cases []struct {
			Config        map[string]any `json:"config"`
			YAML          *string        `json:"yaml"`
			OK            bool           `json:"ok"`
			Want          map[string]any `json:"want"`
			ErrorsContain []string       `json:"errors_contain"`
		} `json:"cases"`
	}
	loadSpec(t, "cases/config.json", &c)
	for i, x := range c.Cases {
		p := filepath.Join(t.TempDir(), "c.json")
		b, _ := json.Marshal(x.Config)
		if x.YAML != nil {
			p, b = filepath.Join(t.TempDir(), "c.yaml"), []byte(*x.YAML)
		}
		os.WriteFile(p, b, 0o644)
		cfg, err := LoadConfig(p)
		if x.OK {
			if err != nil {
				t.Errorf("config[%d] %v: %v", i, x.Config, err)
				continue
			}
			m := toJSONMap(t, cfg)
			for path, want := range x.Want {
				got, ok := lookupPath(m, path)
				if !ok || !reflect.DeepEqual(got, want) {
					t.Errorf("config[%d] %s = %v; want %v", i, path, got, want)
				}
			}
			continue
		}
		if err == nil {
			t.Errorf("config[%d] %v: エラーにならない", i, x.Config)
			continue
		}
		for _, s := range x.ErrorsContain {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("config[%d]: %q がない: %v", i, s, err)
			}
		}
	}
}

func TestSpecHeartbeat(t *testing.T) {
	var c struct {
		Cases []struct {
			Base string  `json:"base"`
			OK   *string `json:"ok"`
			Fail *string `json:"fail"`
		} `json:"cases"`
	}
	loadSpec(t, "cases/heartbeat.json", &c)
	if len(c.Cases) == 0 {
		t.Fatal("cases/heartbeat.json にケースがない")
	}
	for _, x := range c.Cases {
		for _, k := range []struct {
			ok   bool
			want *string
		}{{true, x.OK}, {false, x.Fail}} {
			want := ""
			if k.want != nil {
				want = *k.want
			}
			if got := heartbeatURL(x.Base, k.ok); got != want {
				t.Errorf("heartbeatURL(%q, %v) = %q; want %q", x.Base, k.ok, got, want)
			}
		}
	}
}

// ---------------------------------------------------------------- normalize

func TestSpecNormalize(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(specDir, "cases", "normalize", "*.json"))
	for _, f := range files {
		var c struct {
			Unit  string           `json:"unit"`
			Root  string           `json:"root"`
			SBOM  any              `json:"sbom"`
			Trivy any              `json:"trivy"`
			Want  []map[string]any `json:"want"`
		}
		loadSpec(t, strings.TrimPrefix(f, specDir+"/"), &c)
		d := t.TempDir()
		sp, tp := filepath.Join(d, "s.json"), filepath.Join(d, "t.json")
		b, _ := json.Marshal(c.SBOM)
		os.WriteFile(sp, b, 0o644)
		b, _ = json.Marshal(c.Trivy)
		os.WriteFile(tp, b, 0o644)
		recs, err := Normalize(c.Unit, c.Root, tp, sp)
		if err != nil {
			t.Fatal(err)
		}
		var got []map[string]any
		for _, r := range recs {
			aliases := []any{}
			for _, a := range r.Aliases {
				aliases = append(aliases, a)
			}
			got = append(got, map[string]any{"key": r.Key, "unit": r.Unit, "vuln_id": r.VulnID, "pkg": r.Pkg,
				"pkg_type": r.PkgType, "version": r.Version, "fixed": r.Fixed, "vstatus": r.VStatus,
				"severity": r.Severity, "title": r.Title, "url": r.URL, "location": r.Location, "purl": r.PURL,
				"_aliases": aliases})
		}
		sort.Slice(got, func(i, j int) bool { return got[i]["key"].(string) < got[j]["key"].(string) })
		if !reflect.DeepEqual(toAny(t, got), toAny(t, c.Want)) {
			gb, _ := json.MarshalIndent(got, "", " ")
			t.Errorf("%s: 結果が違う:\n%s", filepath.Base(f), gb)
		}
	}
}

func toAny(t *testing.T, v any) any {
	b, _ := json.Marshal(v)
	var out any
	json.Unmarshal(b, &out)
	return out
}

// ---------------------------------------------------------------- slack

type slackCase struct {
	Slack   map[string]any `json:"slack"`
	Policy  map[string]any `json:"policy"`
	BaseRow map[string]any `json:"base_row"`
	Report  struct {
		Host  string `json:"host"`
		Date  string `json:"date"`
		Items []struct {
			Row  map[string]any `json:"row"`
			Kind string         `json:"kind"`
		} `json:"items"`
		RepeatItems *struct {
			Count int            `json:"count"`
			Kind  string         `json:"kind"`
			Row   map[string]any `json:"row"`
		} `json:"repeat_items"`
		Resolved   []map[string]any       `json:"resolved"`
		Warnings   []string               `json:"warnings"`
		Reboot     string                 `json:"reboot"`
		OpenCounts map[string]int         `json:"open_counts"`
		Assess     map[string]*Assessment `json:"assess"`
		Failed     string                 `json:"failed"`
		Timings    []*Timing              `json:"timings"`
		Skipped    [][2]string            `json:"skipped"`
		Versions   []string               `json:"versions"`
	} `json:"report"`
	Want any `json:"want"`
}

func substAny(v any, i int) any {
	switch x := v.(type) {
	case string:
		return strings.NewReplacer("{i}", fmt.Sprint(i), "{i%7}", fmt.Sprint(i%7)).Replace(x)
	case map[string]any:
		m := map[string]any{}
		for k, vv := range x {
			m[k] = substAny(vv, i)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for j, vv := range x {
			l[j] = substAny(vv, i)
		}
		return l
	}
	return v
}

func (c *slackCase) report(t *testing.T) *Report {
	r := c.Report
	row := func(over map[string]any) *Finding {
		var f Finding
		fromMap(t, mergeAny(c.BaseRow, over), &f)
		return &f
	}
	rp := &Report{Host: r.Host, Date: r.Date, Warnings: r.Warnings, Reboot: r.Reboot, OpenCounts: r.OpenCounts,
		Assess: r.Assess, Failed: r.Failed, Timings: r.Timings,
		Versions: r.Versions}
	for _, x := range r.Items {
		rp.Items = append(rp.Items, Item{row(x.Row), x.Kind})
	}
	if r.RepeatItems != nil {
		for i := 0; i < r.RepeatItems.Count; i++ {
			rp.Items = append(rp.Items, Item{row(substAny(r.RepeatItems.Row, i).(map[string]any)), r.RepeatItems.Kind})
		}
	}
	for _, x := range r.Resolved {
		rp.Resolved = append(rp.Resolved, row(x))
	}
	for _, s := range r.Skipped {
		rp.Skipped = append(rp.Skipped, Skip{s[0], s[1]})
	}
	return rp
}

func TestSpecSlack(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(specDir, "cases", "slack", "*.json"))
	if len(files) == 0 {
		t.Fatal("spec/cases/slack がない")
	}
	for _, f := range files {
		var c slackCase
		loadSpec(t, strings.TrimPrefix(f, specDir+"/"), &c)
		var sc SlackCfg
		fromMap(t, mergeAny(defaults.Config["notify"].(map[string]any)["slack"].(map[string]any), c.Slack), &sc)
		n := &SlackNotifier{Cfg: sc, Policy: defaultPolicy(t, c.Policy)}
		got := toAny(t, n.Render(c.report(t)))
		if !reflect.DeepEqual(got, c.Want) {
			diffPayload(t, filepath.Base(f), got, c.Want)
		}
	}
}

func diffPayload(t *testing.T, name string, got, want any) {
	gb, _ := json.MarshalIndent(got, "", " ")
	wb, _ := json.MarshalIndent(want, "", " ")
	gl, wl := strings.Split(string(gb), "\n"), strings.Split(string(wb), "\n")
	for i := 0; i < len(gl) || i < len(wl); i++ {
		var g, w string
		if i < len(gl) {
			g = gl[i]
		}
		if i < len(wl) {
			w = wl[i]
		}
		if g != w {
			t.Errorf("%s: %d 行目が違う\n got: %s\nwant: %s", name, i+1, g, w)
			return
		}
	}
}

// ---------------------------------------------------------------- report (Markdown)

func TestSpecReport(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(specDir, "cases", "report", "*.json"))
	if len(files) == 0 {
		t.Fatal("spec/cases/report がない")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			var c struct {
				Host    string `json:"host"`
				Now     string `json:"now"`
				Options struct {
					All        bool   `json:"all"`
					Unit       string `json:"unit"`
					NoPackages bool   `json:"no_packages"`
				} `json:"options"`
				Runs     []map[string]any `json:"runs"`
				Meta     map[string]any   `json:"meta"`
				BaseRow  map[string]any   `json:"base_row"`
				Units    []map[string]any `json:"units"`
				Findings []map[string]any `json:"findings"`
				Want     []string         `json:"want"`
			}
			loadSpec(t, strings.TrimPrefix(f, specDir+"/"), &c)
			d := t.TempDir()
			st, err := OpenStore(filepath.Join(d, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			insert := func(table string, row map[string]any) {
				t.Helper()
				var cols, ph []string
				var args []any
				for k, v := range row {
					cols, ph, args = append(cols, k), append(ph, "?"), append(args, v)
				}
				if _, err := st.DB.Exec("INSERT INTO "+table+"("+strings.Join(cols, ",")+") VALUES ("+
					strings.Join(ph, ",")+")", args...); err != nil {
					t.Fatal(err)
				}
			}
			for _, r := range c.Runs {
				insert("runs", r)
			}
			for k, v := range c.Meta {
				if err := st.SetMeta(k, v); err != nil {
					t.Fatal(err)
				}
			}
			for i, u := range c.Units {
				if sbom, ok := u["sbom"]; ok {
					delete(u, "sbom")
					var b []byte
					if s, ok := sbom.(string); ok {
						b = []byte(s)
					} else {
						b, _ = json.Marshal(sbom)
					}
					p := filepath.Join(d, fmt.Sprintf("%d.cdx.json", i))
					if err := os.WriteFile(p, b, 0o600); err != nil {
						t.Fatal(err)
					}
					u["sbom_path"] = p
				}
				insert("units", u)
			}
			for _, r := range c.Findings {
				insert("findings", mergeAny(c.BaseRow, r))
			}
			now, _ := ParseISO(c.Now)
			got, err := RenderReport(st, c.Host, now, ReportOptions{c.Options.All, c.Options.Unit, c.Options.NoPackages})
			if err != nil {
				t.Fatal(err)
			}
			if lines := strings.Split(got, "\n"); !reflect.DeepEqual(lines, c.Want) {
				diffPayload(t, filepath.Base(f), lines, c.Want)
			}
		})
	}
}

// ---------------------------------------------------------------- シナリオ

type scenario struct {
	Env    map[string]string `json:"env"`
	Config map[string]any    `json:"config"`
	Policy map[string]any    `json:"policy"`
	Steps  []map[string]any  `json:"steps"`
	Files  any               `json:"files"`
	Dirs   []string          `json:"dirs"`
}

func substMap(v any, m [][2]string) any {
	switch x := v.(type) {
	case string:
		for _, kv := range m {
			x = strings.ReplaceAll(x, kv[0], kv[1])
		}
		return x
	case map[string]any:
		out := map[string]any{}
		for k, vv := range x {
			out[k] = substMap(vv, m)
		}
		return out
	case []any:
		l := make([]any, len(x))
		for i, vv := range x {
			l[i] = substMap(vv, m)
		}
		return l
	}
	return v
}

type capture struct {
	sent   *[]*Report
	policy Policy
}

func (c capture) Name() string { return "slack" }
func (c capture) Send(rp *Report, _ bool) error {
	(&SlackNotifier{Policy: c.policy}).Render(rp)
	*c.sent = append(*c.sent, rp)
	return nil
}

func TestSpecScenarios(t *testing.T) {
	var base map[string]any
	loadSpec(t, "scenarios/_base.json", &base)
	files, _ := filepath.Glob(filepath.Join(specDir, "scenarios", "*.json"))
	n := 0
	for _, f := range files {
		if strings.HasPrefix(filepath.Base(f), "_") {
			continue
		}
		n++
		var sc scenario
		loadSpec(t, strings.TrimPrefix(f, specDir+"/"), &sc)
		t.Run(filepath.Base(f), func(t *testing.T) { runScenario(t, base, sc) })
	}
	if n == 0 {
		t.Fatal("spec/scenarios にシナリオがない")
	}
}

func runScenario(t *testing.T, base map[string]any, sc scenario) {
	d := t.TempDir()
	state := filepath.Join(d, "fake-state")
	os.MkdirAll(state, 0o755)
	os.MkdirAll(filepath.Join(d, "app"), 0o755)
	t.Setenv("FAKE_STATE", state)
	m := [][2]string{{"{dirname}", SafeName(strings.Trim(d, "/"))}, {"{dir}", d}, {"{fake}", filepath.Join(specDir, "fake")}}
	now := Now()
	for n := 30; n >= 0; n-- {
		m = append(m, [2]string{fmt.Sprintf("{today+%d}", n), now.AddDate(0, 0, n).Format("2006-01-02")},
			[2]string{fmt.Sprintf("{today-%d}", n), now.AddDate(0, 0, -n).Format("2006-01-02")})
	}
	files, _ := sc.Files.(map[string]any)
	for rel, body := range files {
		os.MkdirAll(filepath.Dir(filepath.Join(d, rel)), 0o755)
		os.WriteFile(filepath.Join(d, rel), []byte(body.(string)), 0o644)
	}
	for _, rel := range sc.Dirs {
		os.MkdirAll(filepath.Join(d, rel), 0o755)
	}
	user := mergeAny(base, sc.Config)
	notify := user["notify"].(map[string]any)
	user["notify"] = mergeAny(notify, map[string]any{"policy": orEmpty(sc.Policy)})
	user = substMap(user, m).(map[string]any)
	cp := filepath.Join(d, "cfg.json")
	b, _ := json.Marshal(user)
	os.WriteFile(cp, b, 0o644)
	cfg, err := LoadConfig(cp)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range sc.Env {
		t.Setenv(k, v)
	}
	var pings []string // heartbeat に送った URL の種類 ("ok" / "fail")
	hbBase := sc.Env["SBOMOPS_HEARTBEAT_URL"]
	oldHB := heartbeatGet
	heartbeatGet = func(url string, _ time.Duration) (int, error) {
		switch url {
		case strings.TrimRight(hbBase, "/") + "/fail":
			pings = append(pings, "fail")
		case hbBase:
			pings = append(pings, "ok")
		default:
			pings = append(pings, url)
		}
		return 200, nil
	}
	defer func() { heartbeatGet = oldHB }()
	var sent []*Report
	oldB := buildNotifiers
	buildNotifiers = func(cfg *Config) []Notifier { return []Notifier{capture{&sent, cfg.Notify.Policy}} }
	defer func() { buildNotifiers = oldB }()

	for i, raw := range sc.Steps {
		step := substMap(raw, m).(map[string]any)
		ctx := fmt.Sprintf("step %d: %v", i, step)
		switch {
		case step["set_version"] != nil:
			os.WriteFile(filepath.Join(state, "version"), []byte(step["set_version"].(string)), 0o644)
		case step["write_accepted"] != nil:
			os.WriteFile(cfg.Notify.SuppressFile, []byte(step["write_accepted"].(string)), 0o644)
		case step["fail"] != nil:
			os.WriteFile(filepath.Join(state, "fail"), []byte(strings.Join(strList(step["fail"]), " ")), 0o644)
		case step["rename"] != nil:
			names := strList(step["rename"])
			if err := os.Rename(filepath.Join(d, names[0]), filepath.Join(d, names[1])); err != nil {
				t.Fatal(err)
			}
		case step["mkdir"] != nil:
			for _, x := range step["mkdir"].([]any) {
				os.MkdirAll(filepath.Join(d, x.(string)), 0o755)
			}
		case step["age_notifications"] != nil:
			st, err := OpenDataStore(cfg)
			if err != nil {
				t.Fatal(err)
			}
			days := int(step["age_notifications"].(float64))
			ts := ISO(Now().AddDate(0, 0, -days))
			if _, err := st.DB.Exec("UPDATE findings SET last_notified=? WHERE last_notified IS NOT NULL", ts); err != nil {
				t.Fatal(err)
			}
			st.Close()
		case step["run"] != nil:
			r := step["run"].(map[string]any)
			before, pingsBefore := len(sent), len(pings)
			var logs bytes.Buffer
			savedLog := logger
			logger = log.New(io.MultiWriter(&logs, savedLog.Writer()), "", 0)
			rc, err := Run(cfg, RunOptions{Force: r["force"] == true, NoScan: r["no_scan"] == true})
			logger = savedLog
			if err != nil {
				t.Fatalf("%s: %v", ctx, err)
			}
			exp := step["expect"].(map[string]any)
			if want, ok := exp["log"]; ok {
				for _, re := range strList(want) {
					if !regexp.MustCompile(re).MatchString(logs.String()) {
						t.Errorf("%s: ログに %q がない: %s", ctx, re, logs.String())
					}
				}
			}
			checkExpect(t, ctx, exp, rc, sent[before:])
			if want, ok := exp["heartbeat"]; ok {
				got := append([]string{}, pings[pingsBefore:]...)
				if w := strList(want); fmt.Sprint(got) != fmt.Sprint(w) {
					t.Errorf("%s: heartbeat = %v; want %v", ctx, got, w)
				}
			}
			if want, ok := exp["sbom_dirs"].(float64); ok {
				st, err := OpenDataStore(cfg)
				if err != nil {
					t.Fatal(err)
				}
				us, err := st.Units()
				st.Close()
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]bool{}
				for _, u := range us {
					got[filepath.Dir(u.SbomPath)] = true
				}
				if len(got) != int(want) {
					t.Errorf("%s: sbom_dirs = %v; want %v", ctx, got, want)
				}
			}
			if meta, ok := exp["meta"].(map[string]any); ok {
				st, err := OpenDataStore(cfg)
				if err != nil {
					t.Fatal(err)
				}
				for k, w := range meta {
					got, want := st.GetMetaString(k), w.(string)
					if strings.HasPrefix(want, "!") {
						if got == want[1:] || got == "" {
							t.Errorf("%s: meta %s = %q", ctx, k, got)
						}
					} else if got != want {
						t.Errorf("%s: meta %s = %q; want %q", ctx, k, got, want)
					}
				}
				st.Close()
			}
		default:
			t.Fatalf("不明な step: %v", step)
		}
	}
}

func orEmpty(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func checkExpect(t *testing.T, ctx string, e map[string]any, rc int, sent []*Report) {
	t.Helper()
	if v, ok := e["rc"]; ok && float64(rc) != v.(float64) {
		t.Errorf("%s: rc = %d", ctx, rc)
	}
	if v, ok := e["sent"]; ok && (len(sent) > 0) != v.(bool) {
		t.Errorf("%s: sent = %d", ctx, len(sent))
	}
	if len(sent) == 0 {
		return
	}
	rp := sent[len(sent)-1]
	payload, err := json.Marshal((&SlackNotifier{Policy: defaultPolicy(t, nil)}).Render(rp))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "DUMMY") { // エラーの詳細を載せない
		t.Errorf("%s: payload = %s", ctx, payload)
	}
	if v, ok := e["warnings"]; ok {
		got := []any{}
		for _, w := range rp.Warnings {
			got = append(got, w)
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("%s: warnings = %q; want %q", ctx, got, v)
		}
	}
	if v, ok := e["failed"]; ok && rp.Failed != v {
		t.Errorf("%s: failed = %q; want %q", ctx, rp.Failed, v)
	}
	if v, ok := e["items"]; ok {
		got := []any{}
		for _, it := range rp.Items {
			got = append(got, []any{it.Row.VulnID, it.Kind})
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("%s: items = %v", ctx, got)
		}
	}
	if v, ok := e["host"]; ok && rp.Host != v {
		t.Errorf("%s: host = %q", ctx, rp.Host)
	}
	if v, ok := e["locations"]; ok {
		got := []any{}
		for _, it := range rp.Items {
			got = append(got, it.Row.Location)
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("%s: locations = %v", ctx, got)
		}
	}
	if v, ok := e["resolved"]; ok {
		got := []any{}
		for _, r := range rp.Resolved {
			got = append(got, r.VulnID)
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("%s: resolved = %v", ctx, got)
		}
	}
	if v, ok := e["skipped"]; ok {
		for _, s := range v.([]any) {
			p := s.([]any)
			want := Skip{p[0].(string), p[1].(string)}
			found := false
			for _, x := range rp.Skipped {
				found = found || x == want
			}
			if !found {
				t.Errorf("%s: skipped に %v がない: %v", ctx, want, rp.Skipped)
			}
		}
	}
	if v, ok := e["skipped_exact"]; ok && len(rp.Skipped) != len(v.([]any)) {
		t.Errorf("%s: skipped = %v", ctx, rp.Skipped)
	}
	if v, ok := e["warnings_contain"]; ok {
		for _, s := range v.([]any) {
			found := false
			for _, w := range rp.Warnings {
				found = found || strings.Contains(w, s.(string))
			}
			if !found {
				t.Errorf("%s: 警告に %q がない: %v", ctx, s, rp.Warnings)
			}
		}
	}
	if v, ok := e["versions"]; ok {
		got := []any{}
		for _, x := range rp.Versions {
			if strings.HasPrefix(x, "sbomops: ") {
				x = "sbomops: *"
			}
			got = append(got, x)
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("%s: versions = %v; want %v", ctx, got, v)
		}
	}
	if v, ok := e["timings"]; ok {
		want := v.([]any)
		if len(rp.Timings) != len(want) {
			t.Errorf("%s: timings の数 %d", ctx, len(rp.Timings))
			return
		}
		stat := func(s *Step) any {
			if s == nil {
				return nil
			}
			if s.OK {
				return "ok"
			}
			return "failed"
		}
		for i, w := range want {
			wm := w.(map[string]any)
			g := rp.Timings[i]
			if g.Unit != wm["unit"] || stat(g.Syft) != wm["syft"] || stat(g.Trivy) != wm["trivy"] {
				t.Errorf("%s: timings[%d] = %s syft=%v trivy=%v; want %v", ctx, i, g.Unit, stat(g.Syft), stat(g.Trivy), wm)
			}
			if p, ok := wm["syft_skip_prefix"]; ok {
				if g.SyftSkip == nil || !strings.HasPrefix(*g.SyftSkip, p.(string)) {
					t.Errorf("%s: timings[%d].syft_skip = %v", ctx, i, g.SyftSkip)
				}
			}
		}
	}
}
