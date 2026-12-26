package sbomops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAssessmentOutput(t *testing.T) {
	d := t.TempDir()
	dir, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	p := filepath.Join(d, "out.txt")
	if err := os.Symlink("missing", p); err != nil {
		t.Fatal(err)
	}
	if _, err := readOutput(dir, os.Getuid(), ""); err == nil {
		t.Fatal("symlink")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := readOutput(dir, os.Getuid(), ""); err != nil || s != "[]" {
		t.Fatal(s, err)
	}
}
