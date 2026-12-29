package sbomops

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// 今回の SBOM は、名前の時刻が古くても更新時刻が同じでも消さない。残りは更新時刻の新しい順に keep - 1 件。
func TestPruneSBOMKeepsCurrent(t *testing.T) {
	cur, a, b := "20260101T120000.cdx.json", "20260101T130000.cdx.json", "20260101T140000.cdx.json"
	for _, c := range []struct {
		mtimes [3]int64
		keep   int
		want   []string
	}{
		{[3]int64{1000, 1000, 1000}, 1, []string{cur}},
		{[3]int64{1000, 3000, 2000}, 0, []string{cur}},
		{[3]int64{1000, 3000, 2000}, 2, []string{cur, a}},
		{[3]int64{1000, 1000, 1000}, 3, []string{cur, a, b}},
	} {
		d := t.TempDir()
		for i, name := range []string{cur, a, b} {
			p := filepath.Join(d, name)
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, time.Unix(c.mtimes[i], 0), time.Unix(c.mtimes[i], 0)); err != nil {
				t.Fatal(err)
			}
		}
		pruneSBOM(d, c.keep, filepath.Join(d, cur))
		es, _ := os.ReadDir(d)
		var got []string
		for _, e := range es {
			got = append(got, e.Name())
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v keep=%d: got %v; want %v", c.mtimes, c.keep, got, c.want)
		}
	}
}
