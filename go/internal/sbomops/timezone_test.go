package sbomops

import (
	"bytes"
	"log"
	"regexp"
	"testing"
	"time"
)

// 実行環境のタイムゾーンによらず、内部は UTC、Slack は UTC と日本時間になる。
func TestIndependentOfHostTimezone(t *testing.T) {
	saved, savedLog := time.Local, logger
	defer func() { time.Local, logger = saved, savedLog }()
	// UTC+14 と UTC-12。どの時刻に動かしても、少なくとも一方は UTC と日付が違う
	for _, h := range []int{14, -12} {
		time.Local = time.FixedZone("X", h*3600)
		if want := time.Now().UTC().Format("2006-01-02"); today() != want {
			t.Errorf("today() = %s; want %s", today(), want)
		}
		var b bytes.Buffer
		logger = log.New(&b, "", 0)
		logInfo("x")
		m := regexp.MustCompile(`^(\S+Z) INFO x\n$`).FindStringSubmatch(b.String())
		if m == nil {
			t.Fatalf("log = %q", b.String())
		}
		if ts, err := time.Parse(time.RFC3339, m[1]); err != nil || time.Since(ts).Abs() > time.Minute {
			t.Errorf("log の時刻 %s が UTC でない (%v)", m[1], err)
		}
		TestSpecSlack(t)
	}
}

func TestSpecSlackJST(t *testing.T) {
	var c struct {
		SlackJST [][2]string `json:"slack_jst"`
	}
	loadSpec(t, "cases/util.json", &c)
	if len(c.SlackJST) == 0 {
		t.Fatal("slack_jst がない")
	}
	for _, x := range c.SlackJST {
		if got := addJST(x[0]); got != x[1] {
			t.Errorf("addJST(%q) = %q; want %q", x[0], got, x[1])
		}
	}
}
