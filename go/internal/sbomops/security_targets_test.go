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
	if len(units) != 0 || !failed["app"] {
		t.Fatal(units)
	}
}
