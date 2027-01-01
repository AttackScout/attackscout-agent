package vulns

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
)

// The archive of an ecosystem holds one JSON file per vulnerability: 83,000
// files and 10 GB for Ubuntu. Reading it at each scan took five minutes and
// 2.8 GB of memory. "db update" reads it once and writes an index next to it:
//
//	index/meta.json       what was read, and how many records could not be
//	index/<n>/<release>.gz  one line per package, vulnerability and interval
//	index/<n>/records.gz    one line per vulnerability
//
// A scan reads the lines of the installed packages only. When the index is
// missing or was made from another archive, the scan makes it.
const indexVersion = 6

// allReleases is the only part of the index of a language ecosystem.
const allReleases = "all"

type indexMeta struct {
	Version int    `json:"version"`
	Archive string `json:"archive"` // identity of the archive indexed
	Dir     string `json:"dir"`     // where the other files are, next to meta.json
	// Updated is the last time "db update" checked the archive; zero when the
	// index was made by a scan.
	Updated time.Time `json:"updated,omitzero"`
	// Newest is the date of the most recent change of a record.
	Newest string `json:"newest,omitempty"`
	// Records and Unreadable count the files of the archive.
	Records      int                `json:"records"`
	Unreadable   int                `json:"unreadable"`
	UnreadableID []string           `json:"unreadable_files,omitempty"` // the first ones
	Releases     map[string]release `json:"releases"`
}

// release is what the archive holds for one release of a distribution.
type release struct {
	Rows int `json:"rows"`
	// LastCVE is the date of the last vulnerability published for it.
	LastCVE string `json:"last_cve,omitempty"`
}

// ended returns the date of the last vulnerability of a release, and how long
// it was before the last one of the distribution, in days.
func (x index) ended(name string) (string, int) {
	last, here := "", max(x.meta.Releases[name].LastCVE, x.meta.Releases[proPrefix+name].LastCVE)
	for _, o := range x.meta.Releases {
		last = max(last, o.LastCVE)
	}
	a, err1 := time.Parse("2006-01-02", here)
	b, err2 := time.Parse("2006-01-02", last)
	if err1 != nil || err2 != nil {
		return "", 0
	}
	return here, int(b.Sub(a).Hours() / 24)
}

type index struct {
	dir  string
	meta indexMeta
}

func indexDir(dir, eco string) string {
	return filepath.Join(filepath.Dir(ArchivePath(dir, eco)), "index")
}

// archiveIdentity tells two archives apart without reading them: the size and
// the checksum of the end, which holds the checksums of the last files.
func archiveIdentity(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	const tail = 1 << 20
	if st.Size() > tail {
		if _, err := f.Seek(-tail, io.SeekEnd); err != nil {
			return "", err
		}
	}
	h := crc32.NewIEEE()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d-%08x", st.Size(), h.Sum32()), nil
}

// OwnArchive tells whether a file is an archive that "db update" downloaded in
// the database directory dir: it is where this tool puts it, and the index next to it was
// made from this very file. Any other file of the directory is not ours.
func OwnArchive(dir, file string) bool {
	if dir == "" || filepath.Base(file) != "all.zip" {
		return false
	}
	eco := filepath.Base(filepath.Dir(file))
	ours, err := os.Stat(ArchivePath(dir, eco))
	if err != nil {
		return false
	}
	st, err := os.Stat(file)
	if err != nil || !os.SameFile(ours, st) {
		return false
	}
	var m indexMeta // of any version of this tool
	data, err := os.ReadFile(filepath.Join(indexDir(dir, eco), "meta.json"))
	if err != nil || json.Unmarshal(data, &m) != nil || m.Archive == "" {
		return false
	}
	id, err := archiveIdentity(file)
	return err == nil && id == m.Archive
}

// loadIndex returns the index of an archive, when it matches it.
func loadIndex(dir, eco string) (index, bool) {
	var x index
	data, err := os.ReadFile(filepath.Join(indexDir(dir, eco), "meta.json"))
	if err != nil || json.Unmarshal(data, &x.meta) != nil || x.meta.Version != indexVersion {
		return index{}, false
	}
	x.dir = filepath.Join(indexDir(dir, eco), filepath.Base(x.meta.Dir))
	id, err := archiveIdentity(ArchivePath(dir, eco))
	if err != nil || id != x.meta.Archive {
		return index{}, false
	}
	return x, true
}

// openIndex returns the index of an archive and makes it when needed: next to
// the archive, or in a temporary directory (removed by the returned function)
// when the database directory is read-only.
func openIndex(dir, eco string) (index, func(), error) {
	nop := func() {}
	if x, ok := loadIndex(dir, eco); ok {
		return x, nop, nil
	}
	x, err := makeIndex(dir, eco, time.Time{})
	if err == nil || !errors.Is(err, errIndexDir) {
		return x, nop, err
	}
	tmp, err := os.MkdirTemp("", "attackscout-agent-")
	if err != nil {
		return index{}, nop, err
	}
	clean := func() { _ = os.RemoveAll(tmp) }
	x = index{dir: tmp}
	if x.meta, err = buildIndex(ArchivePath(dir, eco), eco, tmp); err != nil {
		clean()
		return index{}, nop, err
	}
	return x, clean, nil
}

// tempDir is replaced by the tests of a read-only directory.
var tempDir = os.MkdirTemp

var errIndexDir = errors.New("the index cannot be written")

// makeIndex writes the index of an archive next to it. The files go to a new
// directory and meta.json names it at the end, so that an interrupted run or
// another scan never leaves half an index in use.
func makeIndex(dir, eco string, updated time.Time) (index, error) {
	base := indexDir(dir, eco)
	if err := os.MkdirAll(base, 0o750); err != nil {
		return index{}, fmt.Errorf("%w: %w", errIndexDir, err)
	}
	out, err := tempDir(base, "v")
	if err != nil {
		return index{}, fmt.Errorf("%w: %w", errIndexDir, err)
	}
	x := index{dir: out}
	if x.meta, err = buildIndex(ArchivePath(dir, eco), eco, out); err != nil {
		_ = os.RemoveAll(out)
		return index{}, err
	}
	x.meta.Updated, x.meta.Dir = updated, filepath.Base(out)
	if err := writeMeta(base, x.meta); err != nil {
		_ = os.RemoveAll(out)
		return index{}, fmt.Errorf("%w: %w", errIndexDir, err)
	}
	// the previous index
	old, _ := os.ReadDir(base)
	for _, e := range old {
		if e.IsDir() && e.Name() != x.meta.Dir {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
	return x, nil
}

func writeMeta(dir string, m indexMeta) error {
	data, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "meta.json"), data, 0o600)
}

// indexed is what one file of the archive becomes.
type indexed struct {
	file      string
	id        string
	line      []byte
	rows      map[string][]row // by release
	modified  string
	published string
	// keep: write the record even when no followed release is affected. That a
	// CVE has a record tells that the distribution has judged it.
	keep       bool
	unreadable bool
}

// buildIndex reads the archive and writes the index files into out. Files are
// read by several workers; only a few are in memory at any time.
func buildIndex(archive, eco, out string) (indexMeta, error) {
	m := indexMeta{Version: indexVersion, Releases: map[string]release{}}
	var err error
	if m.Archive, err = archiveIdentity(archive); err != nil {
		return m, err
	}
	z, err := zip.OpenReader(archive)
	if err != nil {
		return m, err
	}
	defer func() { _ = z.Close() }()

	jobs := make(chan *zip.File)
	results := make(chan indexed, 16)
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 8) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			for f := range jobs {
				results <- indexFile(f, eco, &buf)
			}
		}()
	}
	go func() {
		for _, f := range z.File {
			if strings.HasSuffix(f.Name, ".json") {
				jobs <- f
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	parts := map[string]*gzFile{}
	open := func(name string) (*gzFile, error) {
		g := parts[name]
		if g == nil {
			var err error
			if g, err = createGz(filepath.Join(out, partFile(name))); err != nil {
				return nil, err
			}
			parts[name] = g
		}
		return g, nil
	}
	write := func(r indexed) error {
		m.Records++
		if r.unreadable {
			m.Unreadable++
			if len(m.UnreadableID) < 20 {
				m.UnreadableID = append(m.UnreadableID, r.file)
			}
			return nil
		}
		m.Newest = max(m.Newest, day(r.modified))
		if len(r.rows) == 0 && !r.keep {
			return nil
		}
		g, err := open(recordsPart)
		if err != nil {
			return err
		}
		if err := g.line(r.id, string(r.line)); err != nil {
			return err
		}
		for rel, rows := range r.rows {
			if g, err = open(rel); err != nil {
				return err
			}
			sum := m.Releases[rel]
			sum.Rows += len(rows)
			sum.LastCVE = max(sum.LastCVE, day(r.published))
			m.Releases[rel] = sum
			for _, x := range rows {
				if err := g.line(x.pkg, x.id, x.introduced, x.fixed, x.last, x.note); err != nil {
					return err
				}
			}
		}
		return nil
	}
	var werr error
	for r := range results {
		if werr == nil {
			werr = write(r)
		}
	}
	for _, g := range parts {
		if err := g.Close(); werr == nil {
			werr = err
		}
	}
	if werr == nil && m.Records == m.Unreadable {
		werr = errors.New("no readable record in the archive")
	}
	return m, werr
}

// day keeps the date of a timestamp.
func day(t string) string {
	if len(t) < 10 {
		return ""
	}
	return t[:10]
}

func indexFile(f *zip.File, eco string, buf *bytes.Buffer) indexed {
	bad := indexed{file: f.Name, unreadable: true}
	rd, err := f.Open()
	if err != nil {
		return bad
	}
	buf.Reset()
	_, err = io.Copy(buf, rd)
	_ = rd.Close()
	if err != nil {
		return bad
	}
	data := buf.Bytes()
	if !distros[eco] {
		return indexLibrary(f.Name, eco, data)
	}
	r, err := parseRecord(data, "versions", "binaries")
	if err != nil {
		return bad
	}
	out := indexed{file: f.Name, id: r.ID, modified: r.Modified, published: r.Published}
	if r.Withdrawn == "" {
		out.rows = distroRows(eco, r)
	}
	out.keep = ownCVE(r.ID) != ""
	if out.line, err = json.Marshal(struct {
		distroMeta
		judgedPackages
		Withdrawn bool `json:"w,omitempty"`
	}{r.distroMeta(), r.judgedPackages(), r.Withdrawn != ""}); err != nil {
		return bad
	}
	return out
}

// distroRows sorts the affected packages of a record by release, without the
// ones of the releases and variants that this tool does not follow.
func distroRows(eco string, r osvRecord) map[string][]row {
	rows := map[string][]row{}
	for _, a := range r.Affected {
		base, suffix, _ := strings.Cut(a.Package.Ecosystem, ":")
		if base != eco {
			continue
		}
		if rel := releaseOf(eco, suffix); rel != "" {
			rows[rel] = append(rows[rel], a.rows(r.ID)...)
		}
	}
	if eco == "Rocky Linux" {
		for _, rs := range rows {
			markSourceNames(rs)
		}
	}
	return rows
}

// markSourceNames recognizes the records of Rocky Linux that name the source
// packages only (bzip2, and not bzip2-libs), as all did before 2026. The ones
// that name the binary packages name the debugging packages too.
func markSourceNames(rows []row) {
	for _, x := range rows {
		if strings.HasSuffix(x.pkg, "-debuginfo") || strings.HasSuffix(x.pkg, "-debugsource") {
			return
		}
	}
	for i := range rows {
		rows[i].note = sourceName
	}
}

// indexLibrary keeps the record of a language package as is, without the
// texts: the osv-scalibr library matches it.
func indexLibrary(file, eco string, data []byte) indexed {
	bad := indexed{file: file, unreadable: true}
	r, err := parseRecord(data)
	if err != nil {
		return bad
	}
	out := indexed{file: file, id: r.ID, modified: r.Modified, published: r.Published}
	if r.Withdrawn != "" {
		return out
	}
	var top map[string]json.RawMessage
	var affected []map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || top["affected"] != nil && json.Unmarshal(top["affected"], &affected) != nil {
		return bad
	}
	for _, k := range []string{"details", "references", "credits", "schema_version"} {
		delete(top, k)
	}
	for _, a := range affected {
		delete(a, "database_specific")
		delete(a, "ecosystem_specific")
	}
	if top["affected"], err = json.Marshal(affected); err != nil {
		return bad
	}
	if out.line, err = json.Marshal(top); err != nil {
		return bad
	}
	if _, err := parseProto(out.line); err != nil {
		return bad
	}
	out.rows = map[string][]row{}
	seen := map[string]bool{}
	for _, a := range r.Affected {
		base, _, _ := strings.Cut(a.Package.Ecosystem, ":")
		k := cleaner.Replace(libraryKey(a.Package.Name))
		if base == eco && k != "" && !seen[k] {
			seen[k] = true
			out.rows[allReleases] = append(out.rows[allReleases], row{pkg: k, id: cleaner.Replace(r.ID)})
		}
	}
	return out
}

// parseProto reads a record for the osv-scalibr library, whatever fields or
// severity types were added to the format since.
func parseProto(data []byte) (*osvpb.Vulnerability, error) {
	v := &osvpb.Vulnerability{}
	err := protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(data, v)
	return v, err
}

var (
	reNameSeparators = regexp.MustCompile(`[-_.]+`)
	reMajorSuffix    = regexp.MustCompile(`/v\d+$`)
)

// libraryKey groups the spellings of a package name (PyPI ignores the case
// and the separators, Go adds the major version): it only selects the records
// that the library then compares exactly.
func libraryKey(name string) string {
	return reNameSeparators.ReplaceAllLiteralString(strings.ToLower(reMajorSuffix.ReplaceAllString(name, "")), "-")
}

const recordsPart = "records"

var reFileName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func partFile(name string) string { return reFileName.ReplaceAllString(name, "_") + ".gz" }

// gzFile writes lines of tab-separated fields.
type gzFile struct {
	f *os.File
	z *gzip.Writer
	w *bufio.Writer
}

func createGz(path string) (*gzFile, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	z, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	return &gzFile{f: f, z: z, w: bufio.NewWriter(z)}, nil
}

func (g *gzFile) line(fields ...string) error {
	for i, s := range fields {
		if i > 0 {
			_ = g.w.WriteByte('\t')
		}
		_, _ = g.w.WriteString(s)
	}
	return g.w.WriteByte('\n')
}

func (g *gzFile) Close() error {
	return errors.Join(g.w.Flush(), g.z.Close(), g.f.Close())
}

var errDamaged = errors.New("damaged index: run \"attackscout-agent db update\" again")

// written tells whether the index has a file for this part.
func (x index) written(name string) bool {
	if name != recordsPart {
		return x.meta.Releases[name].Rows > 0
	}
	for _, r := range x.meta.Releases {
		if r.Rows > 0 {
			return true
		}
	}
	return false
}

// lines calls fn with the first field and the rest of each line of a part
// whose first field is wanted. The slices are only valid during the call.
func (x index) lines(name string, wanted func(first []byte) bool, fn func(first, rest []byte) error) error {
	f, err := os.Open(filepath.Join(x.dir, partFile(name)))
	if errors.Is(err, os.ErrNotExist) {
		if x.written(name) {
			return errDamaged
		}
		return nil // nothing was written for this part
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return err
	}
	r := bufio.NewReaderSize(z, 64<<10)
	var long []byte
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			long = append(long, line...)
			continue
		}
		if len(long) > 0 {
			line = append(long, line...)
			long = long[:0]
		}
		if len(line) > 0 {
			first, rest, _ := bytes.Cut(bytes.TrimSuffix(line, []byte{'\n'}), []byte{'\t'})
			if wanted(first) {
				if err := fn(first, rest); err != nil {
					return err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readRow(p, rest []byte) (row, error) {
	f := strings.Split(string(rest), "\t")
	if len(f) != 5 {
		return row{}, errDamaged
	}
	return row{pkg: string(p), id: f[0], introduced: f[1], fixed: f[2], last: f[3], note: f[4]}, nil
}

// rows returns the affected intervals of the wanted packages in a release.
func (x index) rows(release string, wanted map[string]bool) (map[string][]row, error) {
	out := map[string][]row{}
	err := x.lines(release, func(p []byte) bool { return wanted[string(p)] }, func(p, rest []byte) error {
		r, err := readRow(p, rest)
		out[r.pkg] = append(out[r.pkg], r)
		return err
	})
	return out, err
}

// rowsOf returns the affected intervals of the wanted records in a release, by
// record.
func (x index) rowsOf(release string, wanted func(id string) bool) (map[string][]row, error) {
	out := map[string][]row{}
	err := x.lines(release, func([]byte) bool { return true }, func(p, rest []byte) error {
		if id, _, _ := bytes.Cut(rest, []byte{'\t'}); !wanted(string(id)) {
			return nil
		}
		r, err := readRow(p, rest)
		out[r.id] = append(out[r.id], r)
		return err
	})
	return out, err
}

// records calls fn with the wanted records.
func (x index) records(wanted map[string]bool, fn func(id string, data []byte) error) error {
	if len(wanted) == 0 {
		return nil
	}
	return x.lines(recordsPart, func(id []byte) bool { return wanted[string(id)] }, func(id, rest []byte) error {
		return fn(string(id), rest)
	})
}
