package vulns

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// The archive of Ubuntu is 1 GB. The storage of OSV often gives 10 to 15 MB/s
// to one connection, whatever the speed of the line: four connections take the
// parts of a large archive three times faster.
const partWorkers = 4

// Replaced by the tests.
var (
	partSize  int64 = 16 << 20
	partsFrom int64 = 32 << 20 // smaller archives are downloaded in one piece
)

// remoteArchive is what the server says of an archive, before its download.
type remoteArchive struct {
	size   int64
	etag   string
	crc    string // X-Goog-Hash, "crc32c=..."
	ranges bool
}

// askRemote returns the zero value when the server does not answer: the
// download that follows gives the error.
func askRemote(ctx context.Context, c *http.Client, u string) remoteArchive {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return remoteArchive{}
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Do(req)
	if err != nil {
		return remoteArchive{}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return remoteArchive{}
	}
	r := remoteArchive{size: resp.ContentLength, etag: resp.Header.Get("ETag"), ranges: resp.Header.Get("Accept-Ranges") == "bytes"}
	for _, v := range resp.Header.Values("X-Goog-Hash") {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); strings.HasPrefix(part, "crc32c=") {
				r.crc = part
			}
		}
	}
	return r
}

// RemoteSizes asks how large the archives are, before their download. An
// archive whose server does not answer is left out: the download that follows
// gives the error.
func RemoteSizes(ctx context.Context, remote string, c *http.Client, ecosystems []string) map[string]int64 {
	out := map[string]int64{}
	for _, eco := range ecosystems {
		if _, ok := out[eco]; ok {
			continue
		}
		if r := askRemote(ctx, c, archiveURL(remote, eco)); r.size > 0 {
			out[eco] = r.size
		}
	}
	return out
}

func archiveURL(remote, eco string) string {
	return strings.TrimSuffix(remote, "/") + "/" + url.PathEscape(eco) + "/all.zip"
}

// inParts tells whether an archive is worth several connections and whether
// its parts can be checked: same version for all, and a checksum of the whole.
func (r remoteArchive) inParts() bool {
	return r.ranges && r.size >= partsFrom && r.crc != "" && strings.HasPrefix(r.etag, `"`)
}

// sameFile compares the CRC32C of a file with the one of the archive.
func (r remoteArchive) sameFile(path string) bool {
	if r.crc == "" {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	sum := make([]byte, 4)
	binary.BigEndian.PutUint32(sum, h.Sum32())
	return r.crc == "crc32c="+base64.StdEncoding.EncodeToString(sum)
}

// errParts: the parts are not the ones of the archive announced.
var errParts = errors.New("the server did not send the parts of the same archive")

// downloadArchive writes the archive u to path, in parts when it is large. The
// result is the same as with one connection: when the parts or their
// checksum are not as announced, the archive is downloaded again in one piece.
func downloadArchive(ctx context.Context, c *http.Client, u, path string, r remoteArchive) error {
	if r.inParts() {
		if err := downloadParts(ctx, c, u, path, r); !errors.Is(err, errParts) {
			return err
		}
	}
	return download(ctx, c, u, path)
}

func downloadParts(ctx context.Context, c *http.Client, u, path string, r remoteArchive) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return err
	}
	err = getParts(ctx, c, u, tmp, r)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && !r.sameFile(tmp.Name()) {
		err = errParts
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

func getParts(ctx context.Context, c *http.Client, u string, f *os.File, r remoteArchive) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	c, done := separateConnections(c)
	defer done()
	starts := make(chan int64)
	var wg sync.WaitGroup
	for range partWorkers {
		wg.Go(func() {
			for from := range starts {
				if err := getPart(ctx, c, u, f, r, from); err != nil {
					cancel(err) // the first error stops the others
					return
				}
			}
		})
	}
send:
	for from := int64(0); from < r.size; from += partSize {
		select {
		case starts <- from:
		case <-ctx.Done():
			break send
		}
	}
	close(starts)
	wg.Wait()
	return context.Cause(ctx)
}

func getPart(ctx context.Context, c *http.Client, u string, f *os.File, r remoteArchive, from int64) error {
	to := min(from+partSize, r.size) - 1
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", from, to))
	req.Header.Set("If-Match", r.etag)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusPartialContent || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", from, to, r.size) {
		return errParts
	}
	n, err := io.Copy(io.NewOffsetWriter(f, from), io.LimitReader(resp.Body, to-from+1))
	if err == nil && n != to-from+1 {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// separateConnections returns a client that opens one connection for each
// request in progress: HTTP/2 would send them all through a single one.
func separateConnections(c *http.Client) (*http.Client, func()) {
	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	t, ok := rt.(*http.Transport)
	if !ok {
		return c, func() {}
	}
	t = t.Clone()
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	if t.TLSClientConfig != nil {
		// a transport already used offers HTTP/2 there
		t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	t.MaxIdleConnsPerHost = partWorkers
	own := *c
	own.Transport = t
	return &own, t.CloseIdleConnections
}

// CertificateProblem tells whether a download failed because the certificate of
// the server is signed by an authority that this system does not know.
func CertificateProblem(err error) bool {
	var unknown x509.UnknownAuthorityError
	var roots x509.SystemRootsError
	return errors.As(err, &unknown) || errors.As(err, &roots)
}

// NoRootCertificates tells whether this system has no root certificate at all,
// as the minimal images without the package ca-certificates.
func NoRootCertificates() bool {
	pool, err := x509.SystemCertPool()
	return err == nil && pool.Equal(x509.NewCertPool())
}
