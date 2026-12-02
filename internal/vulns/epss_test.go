package vulns

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

const epssCSV = "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000\ncve,epss,percentile\nCVE-2021-23337,0.42,0.97\nCVE-2000-0001,0.01,0.10\nbad,x,y\nshort\n\n"

func TestReadEPSS(t *testing.T) {
	e, err := ReadEPSS(bytes.NewReader(gz(t, epssCSV)), nil)
	if err != nil || e.Date != "2026-12-01" || len(e.Scores) != 2 || e.Scores["CVE-2021-23337"].Score != 0.42 {
		t.Fatalf("%v %+v", err, e)
	}
	e, _ = ReadEPSS(bytes.NewReader(gz(t, epssCSV)), map[string]bool{"CVE-2000-0001": true})
	if len(e.Scores) != 1 || e.Scores["CVE-2000-0001"].Percentile != 0.10 {
		t.Fatalf("%+v", e)
	}
	// a file without the header line is read as data
	e, err = ReadEPSS(bytes.NewReader(gz(t, "CVE-1,0.5,0.5\n")), nil)
	if err != nil || e.Scores["CVE-1"].Score != 0.5 {
		t.Fatalf("%v %+v", err, e)
	}
	for _, bad := range [][]byte{[]byte("not gzip"), gz(t, ""), gz(t, "#only a comment\n")} {
		if _, err := ReadEPSS(bytes.NewReader(bad), nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := ReadEPSS(bytes.NewReader(gz(t, "cve,epss,percentile\n"+strings.Repeat("x", 2<<20)+"\n")), nil); err == nil {
		t.Error("line too long accepted")
	}
}

func TestLoadAndUpdateEPSS(t *testing.T) {
	dir := t.TempDir()
	if _, ok := LoadEPSS(dir, nil); ok {
		t.Fatal("loaded from nothing")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
		case "/epss":
			_, _ = w.Write(gz(t, epssCSV))
		case "/epss-bad":
			_, _ = w.Write([]byte("not gzip"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res := UpdateFeeds(context.Background(), dir, srv.URL+"/kev", srv.URL+"/epss", srv.URL, srv.Client(), nil, nil)
	if res["FIRST EPSS"] != nil {
		t.Fatal(res["FIRST EPSS"])
	}
	e, ok := LoadEPSS(dir, map[string]bool{"CVE-2021-23337": true})
	if !ok || len(e.Scores) != 1 {
		t.Fatalf("%v %+v", ok, e)
	}
	res = UpdateFeeds(context.Background(), dir, srv.URL+"/kev", srv.URL+"/epss-bad", srv.URL, srv.Client(), nil, nil)
	if res["FIRST EPSS"] == nil {
		t.Fatal("bad EPSS file accepted")
	}
	_ = os.WriteFile(EPSSPath(dir), []byte("broken"), 0o600)
	if _, ok := LoadEPSS(dir, nil); ok {
		t.Fatal("broken file loaded")
	}
	if filepath.Base(EPSSPath(dir)) != "epss_scores-current.csv.gz" {
		t.Fatal(EPSSPath(dir))
	}
}
