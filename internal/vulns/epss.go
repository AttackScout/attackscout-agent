package vulns

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultEPSSURL is the daily EPSS file of FIRST (all CVEs, gzip CSV),
// downloaded by "db update" only.
const DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// EPSSPath is where the EPSS scores are kept.
func EPSSPath(dir string) string { return filepath.Join(dir, "epss", "epss_scores-current.csv.gz") }

// EPSSScore is the probability of exploitation in the next 30 days and its
// percentile among all CVEs.
type EPSSScore struct {
	Score      float64
	Percentile float64
}

// EPSS holds the scores of the wanted CVEs and the date of the model.
type EPSS struct {
	Date   string
	Scores map[string]EPSSScore
}

// ReadEPSS reads the gzip CSV ("#model_version:...,score_date:...", then
// "cve,epss,percentile"). When wanted is not nil, only those CVEs are kept.
func ReadEPSS(r io.Reader, wanted map[string]bool) (EPSS, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return EPSS{}, fmt.Errorf("epss: %w", err)
	}
	defer func() { _ = zr.Close() }()
	out := EPSS{Scores: map[string]EPSSScore{}}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	header := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			for _, part := range strings.Split(line[1:], ",") {
				if k, v, ok := strings.Cut(part, ":"); ok && strings.TrimSpace(k) == "score_date" {
					out.Date = strings.TrimSpace(v)
					if len(out.Date) >= 10 {
						out.Date = out.Date[:10]
					}
				}
			}
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 {
			continue
		}
		if !header {
			header = true
			if f[0] == "cve" {
				continue
			}
		}
		if wanted != nil && !wanted[f[0]] {
			continue
		}
		s, err1 := strconv.ParseFloat(f[1], 64)
		p, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out.Scores[f[0]] = EPSSScore{Score: s, Percentile: p}
	}
	if err := sc.Err(); err != nil {
		return EPSS{}, fmt.Errorf("epss: %w", err)
	}
	if !header {
		return EPSS{}, fmt.Errorf("epss: empty file")
	}
	return out, nil
}

// LoadEPSS reads the scores of the wanted CVEs from the file downloaded by
// "db update"; ok is false when the file is absent or unreadable.
func LoadEPSS(dir string, wanted map[string]bool) (EPSS, bool) {
	if dir == "" {
		return EPSS{}, false
	}
	f, err := os.Open(EPSSPath(dir))
	if err != nil {
		return EPSS{}, false
	}
	defer func() { _ = f.Close() }()
	e, err := ReadEPSS(f, wanted)
	return e, err == nil
}
