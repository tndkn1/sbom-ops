package sbomops

// KEV (CISA) と EPSS (FIRST) を取得してキャッシュする。取得に失敗したら前回のキャッシュを使う。

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const userAgent = "sbomops/1.0"

const maxFeed = 64 << 20

var feedCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func readFeed(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("フィードが大きすぎる")
	}
	return b, err
}

func fetchCached[T any](name, url, path string, maxAge int64, parse func([]byte) map[string]T, warnings *[]string) map[string]T {
	var cached map[string]T
	var modified time.Time
	valid := func() bool {
		age := time.Since(modified).Seconds()
		return age >= 0 && age < float64(maxAge)+86400
	}
	if f, err := os.Open(path); err == nil {
		if st, err := f.Stat(); err == nil {
			modified = st.ModTime()
			if valid() {
				if b, err := readFeed(f, maxFeed); err == nil {
					cached = parse(b)
				}
			}
		}
		f.Close()
		if cached != nil && time.Since(modified).Seconds() < float64(maxAge) {
			return cached
		}
	}
	var result map[string]T
	err := func() error {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", userAgent)
		c := &http.Client{Timeout: 60 * time.Second}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		b, err := readFeed(resp.Body, maxFeed)
		if err != nil {
			return err
		}
		result = parse(b)
		if result == nil {
			return fmt.Errorf("フィードが不正")
		}
		return AtomicWrite(path, b, 0o644)
	}()
	if err == nil {
		return result
	}
	msg := name + " 更新失敗 (前回のキャッシュを使用)"
	if cached == nil || !valid() {
		cached = nil
		msg = name + " 更新失敗 (利用可能なデータなし)"
	}
	*warnings = append(*warnings, msg)
	logWarn("%s", msg)
	return cached
}

func parseKEV(b []byte) map[string]bool {
	var v struct {
		Count           *int `json:"count"`
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(b, &v) != nil || len(v.Vulnerabilities) == 0 || (v.Count != nil && *v.Count != len(v.Vulnerabilities)) {
		return nil
	}
	ids := map[string]bool{}
	for _, x := range v.Vulnerabilities {
		if !feedCVE.MatchString(x.CveID) {
			return nil
		}
		ids[x.CveID] = true
	}
	return ids
}

type Enricher struct {
	KEV      map[string]bool
	EPSS     map[string]float64
	Warnings []string
}

func NewEnricher(cfg *Config, dataDir string) *Enricher {
	e := cfg.Enrich
	d := filepath.Join(dataDir, "feeds")
	age := MustDuration(e.Refresh)
	if age == 0 {
		age = 43200
	}
	en := &Enricher{KEV: map[string]bool{}, EPSS: map[string]float64{}}
	if e.KEV {
		en.KEV = fetchCached("KEV", e.KEVURL, filepath.Join(d, "kev.json"), age, parseKEV, &en.Warnings)
	}
	if e.EPSS {
		en.EPSS = fetchCached("EPSS", e.EPSSURL, filepath.Join(d, "epss.csv.gz"), age, parseEPSS, &en.Warnings)
	}
	logInfo("enrich: KEV %d 件, EPSS %d 件", len(en.KEV), len(en.EPSS))
	return en
}

func parseEPSS(data []byte) map[string]float64 {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer gz.Close()
	b, err := readFeed(gz, 128<<20)
	if err != nil {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	r := csv.NewReader(strings.NewReader(strings.Join(lines, "\n")))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil || len(recs) == 0 {
		return nil
	}
	ci, ei := -1, -1
	for i, h := range recs[0] {
		switch h {
		case "cve":
			ci = i
		case "epss":
			ei = i
		}
	}
	if ci < 0 || ei < 0 {
		return nil
	}
	scores := map[string]float64{}
	for _, row := range recs[1:] {
		if len(row) <= ci || len(row) <= ei || !feedCVE.MatchString(row[ci]) {
			return nil
		}
		v, err := strconv.ParseFloat(row[ei], 64)
		if err != nil || !(v >= 0 && v <= 1) {
			return nil
		}
		scores[row[ci]] = v
	}
	if len(scores) == 0 {
		return nil
	}
	return scores
}

// Apply は KEV / EPSS を検出に付ける (VendorIDs の CVE 別名も見る)。
func (en *Enricher) Apply(rec *Finding) {
	ids := append([]string{rec.VulnID}, rec.Aliases...)
	rec.Aliases = nil
	rec.KEV = 0
	var best *float64
	for _, i := range ids {
		if en.KEV[i] {
			rec.KEV = 1
		}
		if v, ok := en.EPSS[i]; ok && (best == nil || v > *best) {
			x := v
			best = &x
		}
	}
	rec.EPSS = best
}
