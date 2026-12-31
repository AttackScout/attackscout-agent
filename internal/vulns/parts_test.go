package vulns

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// partServer serves one file as the OSV storage does: ranges, ETag and
// checksum. edit may change an answer; it returns true when it has replied.
type partServer struct {
	mu      sync.Mutex
	data    []byte
	hash    string // X-Goog-Hash, computed when empty
	edit    func(w http.ResponseWriter, r *http.Request) bool
	ranges  int
	whole   int
	remotes map[string]bool // connections
	protos  map[string]bool
}

func googHash(data []byte) string {
	sum := make([]byte, 4)
	binary.BigEndian.PutUint32(sum, crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
	return "crc32c=" + base64.StdEncoding.EncodeToString(sum)
}

func (s *partServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if r.Method == http.MethodGet {
		if r.Header.Get("Range") != "" {
			s.ranges++
			s.remotes[r.RemoteAddr] = true
			s.protos[r.Proto] = true
		} else {
			s.whole++
		}
	}
	s.mu.Unlock()
	h := s.hash
	if h == "" {
		h = googHash(s.data)
	}
	w.Header().Set("X-Goog-Hash", h+",md5=AAAA")
	w.Header().Set("ETag", `"v1"`)
	if s.edit != nil && s.edit(w, r) {
		return
	}
	http.ServeContent(w, r, "all.zip", time.Time{}, bytes.NewReader(s.data))
}

func startParts(t *testing.T) (*partServer, *httptest.Server) {
	t.Helper()
	old, oldSize := partsFrom, partSize
	partsFrom, partSize = 64<<10, 64<<10
	t.Cleanup(func() { partsFrom, partSize = old, oldSize })
	data := make([]byte, 1<<20+123)
	rand.New(rand.NewSource(1)).Read(data)
	s := &partServer{data: data, remotes: map[string]bool{}, protos: map[string]bool{}}
	srv := httptest.NewUnstartedServer(s)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return s, srv
}

func getArchive(t *testing.T, srv *httptest.Server) ([]byte, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "npm", "all.zip")
	r := askRemote(context.Background(), srv.Client(), srv.URL)
	if err := downloadArchive(context.Background(), srv.Client(), srv.URL, path, r); err != nil {
		if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 0 {
			t.Errorf("files left after a failure: %v", left)
		}
		return nil, err
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
		t.Errorf("temporary files left: %v", left)
	}
	return got, nil
}

// A large archive comes through several connections, whole and in order.
func TestDownloadInParts(t *testing.T) {
	s, srv := startParts(t)
	s.edit = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Range") != "" {
			time.Sleep(5 * time.Millisecond) // so that no connection does it all
		}
		return false
	}
	got, err := getArchive(t, srv)
	if err != nil || !bytes.Equal(got, s.data) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	if s.ranges != 17 || s.whole != 0 {
		t.Errorf("%d parts and %d whole downloads", s.ranges, s.whole)
	}
	// HTTP/2 would send every part through one connection, as slow as one
	if len(s.remotes) < 2 || len(s.remotes) > partWorkers || !s.protos["HTTP/1.1"] || len(s.protos) != 1 {
		t.Errorf("connections: %v, protocols: %v", s.remotes, s.protos)
	}
}

// When the parts cannot be trusted, the archive is downloaded in one piece.
func TestDownloadInPartsFallsBack(t *testing.T) {
	isRange := func(r *http.Request) bool { return r.Header.Get("Range") != "" }
	cases := map[string]func(s *partServer){
		"small file": func(*partServer) { partsFrom = 1 << 30 },
		"no ranges": func(s *partServer) {
			s.edit = func(w http.ResponseWriter, r *http.Request) bool { r.Header.Del("Range"); return false }
		},
		"no identifier": func(s *partServer) {
			s.edit = func(w http.ResponseWriter, _ *http.Request) bool { w.Header().Del("ETag"); return false }
		},
		"replaced meanwhile": func(s *partServer) {
			s.edit = func(w http.ResponseWriter, r *http.Request) bool {
				if isRange(r) && r.Header.Get("If-Match") == `"v1"` {
					w.WriteHeader(http.StatusPreconditionFailed)
					return true
				}
				return false
			}
		},
		"another range": func(s *partServer) {
			s.edit = func(w http.ResponseWriter, r *http.Request) bool {
				if isRange(r) {
					r.Header.Set("Range", "bytes=0-65535")
				}
				return false
			}
		},
		"damaged part": func(s *partServer) {
			var once sync.Once
			s.edit = func(w http.ResponseWriter, r *http.Request) (done bool) {
				if r.Header.Get("Range") == "bytes=0-65535" {
					once.Do(func() {
						w.Header().Set("Content-Range", "bytes 0-65535/1048699")
						w.WriteHeader(http.StatusPartialContent)
						_, _ = w.Write(make([]byte, 65536))
						done = true
					})
				}
				return done
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s, srv := startParts(t)
			change(s)
			got, err := getArchive(t, srv)
			if err != nil || !bytes.Equal(got, s.data) {
				t.Fatalf("%d bytes, %v", len(got), err)
			}
			if s.whole != 1 {
				t.Errorf("%d whole downloads, %d parts", s.whole, s.ranges)
			}
		})
	}
}

// A connection that breaks is an error, not a truncated archive.
func TestDownloadInPartsBroken(t *testing.T) {
	s, srv := startParts(t)
	s.edit = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.Header.Get("Range"), "bytes=262144-") {
			w.Header().Set("Content-Range", "bytes 262144-327679/1048699")
			w.Header().Set("Content-Length", "65536")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(make([]byte, 100))
			panic(http.ErrAbortHandler)
		}
		return false
	}
	if got, err := getArchive(t, srv); err == nil {
		t.Fatalf("no error, %d bytes", len(got))
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := askRemote(context.Background(), srv.Client(), srv.URL)
	if err := downloadArchive(context.Background(), srv.Client(), srv.URL, filepath.Join(file, "all.zip"), r); err == nil {
		t.Error("a directory that cannot be created must be an error")
	}
}

func TestCertificateProblem(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	err := download(context.Background(), &http.Client{}, srv.URL, filepath.Join(t.TempDir(), "x"))
	if err == nil || !CertificateProblem(err) {
		t.Errorf("unknown authority: %v", err)
	}
	if err := download(context.Background(), srv.Client(), srv.URL, filepath.Join(t.TempDir(), "x")); err == nil || CertificateProblem(err) {
		t.Errorf("HTTP 404 is not a certificate problem: %v", err)
	}
	if CertificateProblem(nil) {
		t.Error("no error, no problem")
	}
	_ = NoRootCertificates() // depends on the machine
}
