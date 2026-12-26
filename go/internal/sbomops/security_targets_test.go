package sbomops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollision(t *testing.T) {
	d := t.TempDir()
	for _, name := range []string{"app:x", "app_x"} {
		if err := os.Mkdir(filepath.Join(d, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{Targets: []Target{{ID: "app", Type: "dir", Enabled: true, Every: "1d", MaxRuntime: "1h", MemMax: "1G", PathGlob: d + "/*"}}}
	units, failed := ExpandTargets(cfg, true, nil)
	// ハッシュで区別して両方調べる
	if len(units) != 2 || units[0].ID == units[1].ID || len(failed) != 0 {
		t.Fatal(units, failed)
	}
}

// target の id どうしの保存名が重なるときは、どちらも更新しない。
func TestCollisionBetweenTargets(t *testing.T) {
	d := t.TempDir()
	cfg := &Config{}
	for _, id := range []string{"a:b", "a_b", "資料", "写真"} {
		cfg.Targets = append(cfg.Targets, Target{ID: id, Type: "dir", Enabled: true, Every: "1d", MaxRuntime: "1h", MemMax: "1G", Path: d})
	}
	units, failed := ExpandTargets(cfg, true, nil)
	if len(units) != 2 || units[0].ID != "資料" || units[1].ID != "写真" || len(failed) != 2 || !failed["a:b"] || !failed["a_b"] {
		t.Fatal(units, failed)
	}
}
