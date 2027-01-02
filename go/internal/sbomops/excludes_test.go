package sbomops

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// target の exclude → 全体の exclude → ツールの置き場 → .git とデータ。exclude_tool_caches: false で外れる
// (tests/test_units.py の test_expand_excludes_order_and_tool_caches と同じ)
func TestExpandExcludesOrderAndToolCaches(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	args := func(extra string) []string {
		p := filepath.Join(t.TempDir(), "c.yaml")
		y := "data_dir: /data\nexclude: [\"/elsewhere/*/.codex/log\"]\n" + extra +
			"targets:\n  - {id: h, type: dir, path_glob: \"" + filepath.Join(d, ".*") + "\", exclude: [\"./sessions/**\"]}\n"
		if err := os.WriteFile(p, []byte(y), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(p)
		if err != nil {
			t.Fatal(err)
		}
		units, _ := ExpandTargets(cfg, false, nil)
		if len(units) != 1 {
			t.Fatalf("units = %v", units)
		}
		var out []string
		for _, a := range units[0].SyftArgs {
			if a != "--exclude" {
				out = append(out, a)
			}
		}
		return out
	}
	want := []string{"./sessions/**", "**/.codex/.tmp/**", "./.tmp/**",
		"**/.claude/plugins/marketplaces/**", "**/.claude/plugins/.trash/**", "./**/.git/**"}
	if got := args(""); !reflect.DeepEqual(got, want) {
		t.Errorf("既定: %v; want %v", got, want)
	}
	want = []string{"./sessions/**", "./**/.git/**"}
	if got := args("exclude_tool_caches: false\n"); !reflect.DeepEqual(got, want) {
		t.Errorf("exclude_tool_caches: false: %v; want %v", got, want)
	}
}
