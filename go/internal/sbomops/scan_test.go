package sbomops

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// タイムゾーンを変えてファイル名の時刻が戻っても、作ったばかりの SBOM を消さない。
func TestPruneSBOMKeepsNewestAfterTimezoneChange(t *testing.T) {
	d := t.TempDir()
	for name, mtime := range map[string]int64{"20260102T030000.cdx.json": 1000, "20260101T140000.cdx.json": 2000} {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Unix(mtime, 0), time.Unix(mtime, 0)); err != nil {
			t.Fatal(err)
		}
	}
	pruneSBOM(d, 1)
	left, _ := filepath.Glob(filepath.Join(d, "*"))
	if len(left) != 1 || filepath.Base(left[0]) != "20260101T140000.cdx.json" {
		t.Errorf("left = %v", left)
	}
}
