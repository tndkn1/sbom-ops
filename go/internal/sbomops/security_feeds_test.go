package sbomops

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFeedFallback(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer s.Close()
	d := t.TempDir()
	p := filepath.Join(d, "feeds", "kev.json")
	old := "{\"vulnerabilities\":[{\"cveID\":\"CVE-2025-1234\"}]}"
	if err := AtomicWrite(p, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Enrich.KEV = true
	cfg.Enrich.KEVURL = s.URL
	cfg.Enrich.Refresh = "1h"
	for _, h := range []time.Duration{2, 100} {
		if err := os.Chtimes(p, time.Now(), time.Now().Add(-h*time.Hour)); err != nil {
			t.Fatal(err)
		}
		en := NewEnricher(cfg, d)
		b, err := os.ReadFile(p)
		if err != nil || string(b) != old || len(en.Warnings) == 0 || en.KEV["CVE-2025-1234"] != (h == 2) {
			t.Fatal(h, en)
		}
	}
}

func TestEPSS(t *testing.T) {
	for _, score := range []string{"0.8", "nan"} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write([]byte("#date\ncve,epss,percentile\nCVE-2025-1234," + score + ",0.9\n")); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		data := parseEPSS(buf.Bytes())
		if (score == "0.8" && data["CVE-2025-1234"] != 0.8) || (score == "nan" && data != nil) {
			t.Fatal(data)
		}
	}
}
