package sbomops

import (
	"os"
	"testing"
	"time"
)

// 「今日」の計算が設定の読み込みの前後でずれないよう、テスト全体を既定のタイムゾーンで動かす。
func TestMain(m *testing.M) {
	if err := setTimezone(defaults.Config["timezone"]); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func restoreTimezone(t *testing.T) {
	old := time.Local
	t.Cleanup(func() { time.Local = old })
}

func TestSpecFmtTS(t *testing.T) {
	restoreTimezone(t)
	var c struct {
		FmtTS [][3]any `json:"fmt_ts"`
	}
	loadSpec(t, "cases/util.json", &c)
	if len(c.FmtTS) == 0 {
		t.Fatal("fmt_ts がない")
	}
	for _, x := range c.FmtTS {
		if err := setTimezone(x[0]); err != nil {
			t.Fatal(err)
		}
		if got := fmtTS(x[1]); got != x[2] {
			t.Errorf("fmtTS(%v) [%v] = %q; want %q", x[1], x[0], got, x[2])
		}
	}
}

// 設定のタイムゾーンが実行環境より優先され、通知の時刻に効く。
func TestTimezoneApplied(t *testing.T) {
	restoreTimezone(t)
	time.Local = time.UTC
	if _, err := LoadConfig(""); err != nil {
		t.Fatal(err)
	}
	if got := time.Unix(0, 0).Format("15:04"); got != "09:00" {
		t.Errorf("got %s; want 09:00", got)
	}
}
