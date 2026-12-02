// Package backup keeps snapshots of what an operator set up: tempeh.yaml
// as it was written, and the rules added on the dashboard or through the
// API (CEL policies, Sigma uploads). A snapshot is one archive: a gzipped
// tar with a manifest first, then each file, each checked against the
// manifest's hash when read back. Runtime state (bans, offenders, rule
// hits, what was learned) is no part of it: it builds up again, and an
// old ban brought back would be wrong.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/flock"
)

// Format is the manifest's format; a snapshot of a later one is refused.
const Format = 1

// The kinds of snapshot. Manual and imported ones stay until removed;
// tempeh keeps the newest Keep of each automatic kind.
const (
	KindManual        = "manual"
	KindDaily         = "daily"
	KindBeforeRestore = "before-restore"
	KindImported      = "imported"
)

// Where each file stands in an archive.
const (
	ManifestPath = "manifest.json"
	ConfigPath   = "tempeh.yaml"
	PoliciesDir  = "policies/" // the CEL rules added (policies_dir)
	SigmaDir     = "sigma/"    // the Sigma rules uploaded (sigma.custom_dir)
)

// Bounds on what an archive may hold, checked as it is read: one from
// elsewhere (an import) or a data directory someone else may write.
const (
	MaxFiles     = 4096
	MaxFileBytes = 4 << 20  // one file
	MaxBytes     = 32 << 20 // all of them, unpacked
)

// File is one file of a snapshot.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest says what a snapshot is and holds.
type Manifest struct {
	Format  int       `json:"format"`
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Name    string    `json:"name,omitempty"` // given by whoever made it
	By      string    `json:"by,omitempty"`
	Created time.Time `json:"created"`
	Version string    `json:"version,omitempty"` // tempeh's, that made it
	Node    string    `json:"node,omitempty"`
	Files   []File    `json:"files"`
	// Digest is a hash of what the files hold, by path: two snapshots of
	// the same setup have the same one, whenever and by whom made.
	Digest string `json:"digest"`
	Bytes  int64  `json:"bytes,omitempty"` // the archive's size, as listed
	// From names the snapshot an imported one was exported from: its id,
	// the worker and tempeh that made it.
	From string `json:"from,omitempty"`
}

// Snapshot is a snapshot read back: its manifest and its files.
type Snapshot struct {
	Manifest
	files map[string][]byte
}

// File is the file at path, false when the snapshot has none.
func (s *Snapshot) File(path string) ([]byte, bool) {
	b, ok := s.files[path]
	return b, ok
}

// Under is the files under dir (PoliciesDir, SigmaDir) by their names.
func (s *Snapshot) Under(dir string) map[string][]byte {
	out := map[string][]byte{}
	for p, b := range s.files {
		if name, ok := strings.CutPrefix(p, dir); ok {
			out[name] = b
		}
	}
	return out
}

// Files is every file, by path.
func (s *Snapshot) Files() map[string][]byte { return s.files }

// ruleName is the name of a rule file a snapshot takes: as tempeh writes
// them (<id>.yml), the id as a rule id may be.
var ruleName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.yml$`)

// RuleName reports whether name is that of a rule file tempeh wrote, the
// only ones a snapshot takes and a restore puts back or removes.
func RuleName(name string) bool { return ruleName.MatchString(name) && !strings.Contains(name, "..") }

// validPath reports whether an archive may hold a file at p.
func validPath(p string) bool {
	if p == ConfigPath || p == SecretsPath {
		return true
	}
	for _, dir := range []string{PoliciesDir, SigmaDir} {
		if name, ok := strings.CutPrefix(p, dir); ok {
			return RuleName(name)
		}
	}
	return false
}

// Sources are where a snapshot's files are read from; "" leaves a kind out.
type Sources struct {
	Config   string // tempeh.yaml
	Policies string // policies_dir
	Sigma    string // sigma.custom_dir
	// Owned says whether a rule file under PoliciesDir or SigmaDir is one
	// tempeh wrote: it holds the one rule its name says. nil takes every
	// file named as tempeh names them (RuleName).
	Owned func(dir, name string, data []byte) bool
}

// Collect reads what a snapshot holds: tempeh.yaml, and each rule file
// tempeh wrote in the two directories (<id>.yml holding rule <id>; a file
// put there by hand otherwise is left out, as a restore leaves it alone).
// A missing directory holds nothing.
func Collect(src Sources) (map[string][]byte, error) {
	files := map[string][]byte{}
	total := 0
	add := func(path string, b []byte) error {
		if len(b) > MaxFileBytes {
			return fmt.Errorf("%s is larger than %d MB", path, MaxFileBytes>>20)
		}
		if total += len(b); total > MaxBytes || len(files) >= MaxFiles {
			return fmt.Errorf("more than a snapshot holds (%d files, %d MB)", MaxFiles, MaxBytes>>20)
		}
		files[path] = b
		return nil
	}
	if src.Config != "" {
		b, err := os.ReadFile(src.Config)
		if err != nil {
			return nil, err
		}
		if err := add(ConfigPath, b); err != nil {
			return nil, err
		}
	}
	for _, d := range []struct{ dir, prefix string }{{src.Policies, PoliciesDir}, {src.Sigma, SigmaDir}} {
		if d.dir == "" {
			continue
		}
		var owned func(name string, data []byte) bool
		if src.Owned != nil {
			prefix := d.prefix
			owned = func(name string, data []byte) bool { return src.Owned(prefix, name, data) }
		}
		rules, err := ReadRules(d.dir, owned)
		if err != nil {
			return nil, err
		}
		for name, b := range rules {
			if err := add(d.prefix+name, b); err != nil {
				return nil, err
			}
		}
	}
	return files, nil
}

// ReadRules reads the rule files tempeh wrote in dir, by name: named as
// tempeh names them (RuleName), and, with owned, those it takes; none for a
// directory that is not there.
func ReadRules(dir string, owned func(name string, data []byte) bool) (map[string][]byte, error) {
	out := map[string][]byte{}
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !RuleName(e.Name()) {
			continue
		}
		if info, err := e.Info(); err != nil || info.Size() > MaxFileBytes {
			continue // not one tempeh wrote: its rules are far smaller
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if len(b) > MaxFileBytes || owned != nil && !owned(e.Name(), b) {
			continue
		}
		out[e.Name()] = b
	}
	return out, nil
}

// Digest is the hash of files by path: what Manifest.Digest holds.
func Digest(files map[string][]byte) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		if p == SecretsPath {
			continue // the setup is what it holds, with or without them
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		sum := sha256.Sum256(files[p])
		fmt.Fprintf(h, "%s\x00%x\n", p, sum)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Write writes m and files as an archive; m's Files and Digest are filled
// in from files.
func Write(w io.Writer, m Manifest, files map[string][]byte) error {
	paths := make([]string, 0, len(files))
	for p := range files {
		if !validPath(p) {
			return fmt.Errorf("a snapshot holds no file at %q", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	m.Format = Format
	m.Files = make([]File, 0, len(paths))
	for _, p := range paths {
		sum := sha256.Sum256(files[p])
		m.Files = append(m.Files, File{Path: p, Size: int64(len(files[p])), SHA256: hex.EncodeToString(sum[:])})
	}
	m.Digest = Digest(files)
	m.Bytes = 0
	man, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	put := func(name string, b []byte) error {
		h := &tar.Header{Name: name, Mode: 0o640, Size: int64(len(b)), ModTime: m.Created, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := put(ManifestPath, man); err != nil {
		return err
	}
	for _, p := range paths {
		if err := put(p, files[p]); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// Read reads an archive back, all of it: the manifest first, then every
// file it names and nothing else, each with the hash it gives, none
// outside the paths a snapshot has, within the bounds above.
func Read(r io.Reader) (*Snapshot, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a snapshot: %w", err)
	}
	defer gz.Close()
	// Unpacked, the whole of it is bounded: a small archive that unpacks
	// to gigabytes stops at the bound.
	lim := &io.LimitedReader{R: gz, N: MaxBytes + MaxFiles*1024 + 1<<20}
	tr := tar.NewReader(lim)
	var m *Manifest
	files := map[string][]byte{}
	total := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if lim.N <= 0 {
				return nil, errors.New("the snapshot unpacks to more than one holds")
			}
			return nil, fmt.Errorf("not a snapshot: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("the snapshot holds %q, which is not a plain file", h.Name)
		}
		if h.Size < 0 || h.Size > MaxFileBytes {
			return nil, fmt.Errorf("%q is larger than a snapshot's file may be", h.Name)
		}
		if total += int(h.Size); total > MaxBytes || len(files) >= MaxFiles {
			return nil, errors.New("the snapshot holds more than one may")
		}
		b, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil || int64(len(b)) != h.Size {
			return nil, fmt.Errorf("%q is cut short", h.Name)
		}
		if m == nil {
			if h.Name != ManifestPath {
				return nil, errors.New("not a snapshot: it does not start with its manifest")
			}
			m = &Manifest{}
			if err := json.Unmarshal(b, m); err != nil {
				return nil, fmt.Errorf("the manifest: %w", err)
			}
			if m.Format < 1 || m.Format > Format {
				return nil, fmt.Errorf("a snapshot of format %d, which this tempeh does not read", m.Format)
			}
			continue
		}
		if !validPath(h.Name) {
			return nil, fmt.Errorf("the snapshot holds %q, where a snapshot holds nothing", h.Name)
		}
		if _, dup := files[h.Name]; dup {
			return nil, fmt.Errorf("the snapshot holds %q twice", h.Name)
		}
		files[h.Name] = b
	}
	if m == nil {
		return nil, errors.New("not a snapshot: no manifest")
	}
	if len(m.Files) != len(files) {
		return nil, errors.New("the snapshot's files are not those its manifest names")
	}
	for _, f := range m.Files {
		b, ok := files[f.Path]
		sum := sha256.Sum256(b)
		if !ok || int64(len(b)) != f.Size || hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, fmt.Errorf("%s is not what the manifest says it is", f.Path)
		}
	}
	if Digest(files) != m.Digest {
		return nil, errors.New("the snapshot's digest is not that of its files")
	}
	return &Snapshot{Manifest: *m, files: files}, nil
}

// Store keeps snapshots in a directory, one archive each (<id>.tar.gz).
type Store struct {
	Dir     string
	Keep    int    // the newest kept of each automatic kind (default 14)
	Version string // tempeh's, written into each manifest
	Node    string
	Now     func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) keep() int {
	if s.Keep > 0 {
		return s.Keep
	}
	return 14
}

// validID is a snapshot's id as Create makes them.
var validID = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-(manual|daily|before-restore|imported)(-[0-9]{1,4})?$`)

// ValidID reports whether id names a snapshot (and nothing else on disk).
func ValidID(id string) bool { return validID.MatchString(id) }

func (s *Store) path(id string) string { return filepath.Join(s.Dir, id+".tar.gz") }

func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(s.Dir, 0o750); err != nil {
		return nil, err
	}
	return flock.Lock(filepath.Join(s.Dir, ".lock"))
}

// MaxName bounds a snapshot's name.
const MaxName = 200

// Create keeps files as a new snapshot of kind, and lets go of the oldest
// of an automatic kind beyond Keep.
func (s *Store) Create(kind, name, by string, files map[string][]byte) (Manifest, error) {
	unlock, err := s.lock()
	if err != nil {
		return Manifest{}, err
	}
	defer unlock()
	return s.create(kind, name, by, "", files)
}

func (s *Store) create(kind, name, by, from string, files map[string][]byte) (Manifest, error) {
	switch kind {
	case KindManual, KindDaily, KindBeforeRestore, KindImported:
	default:
		return Manifest{}, fmt.Errorf("no kind of snapshot %q", kind)
	}
	if _, sealed := files[SecretsPath]; sealed && kind != KindImported {
		return Manifest{}, errors.New("a snapshot made here holds no secrets")
	}
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > MaxName || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return Manifest{}, fmt.Errorf("a name of %d characters at most, on one line", MaxName)
	}
	now := s.now().UTC()
	id := now.Format("20060102T150405Z") + "-" + kind
	for i := 2; fileThere(s.path(id)); i++ {
		if i > 9999 {
			return Manifest{}, errors.New("too many snapshots in one second")
		}
		id = now.Format("20060102T150405Z") + "-" + kind + "-" + strconv.Itoa(i)
	}
	m := Manifest{ID: id, Kind: kind, Name: name, By: by, Created: now, Version: s.Version, Node: s.Node, From: from}
	var buf bytes.Buffer
	if err := Write(&buf, m, files); err != nil {
		return Manifest{}, err
	}
	if err := writeAtomic(s.path(id), buf.Bytes()); err != nil {
		return Manifest{}, err
	}
	// The manifest as written, read back from what was made.
	snap, err := Read(bytes.NewReader(buf.Bytes()))
	if err != nil {
		os.Remove(s.path(id))
		return Manifest{}, err
	}
	snap.Bytes = int64(buf.Len())
	if kind == KindDaily || kind == KindBeforeRestore {
		s.rotate(kind)
	}
	return snap.Manifest, nil
}

// rotate lets go of the oldest snapshots of kind beyond Keep.
func (s *Store) rotate(kind string) {
	var ids []string
	for _, id := range s.ids() {
		if kindOf(id) == kind {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids) // the time sorts as text
	for len(ids) > s.keep() {
		os.Remove(s.path(ids[0]))
		ids = ids[1:]
	}
}

// kindOf is the kind an id names.
func kindOf(id string) string {
	_, rest, _ := strings.Cut(id, "Z-")
	for _, k := range []string{KindBeforeRestore, KindManual, KindDaily, KindImported} {
		if rest == k || strings.HasPrefix(rest, k+"-") {
			return k
		}
	}
	return ""
}

// ids are the snapshots in the directory, by file name.
func (s *Store) ids() []string {
	ents, _ := os.ReadDir(s.Dir)
	var out []string
	for _, e := range ents {
		if id, ok := strings.CutSuffix(e.Name(), ".tar.gz"); ok && e.Type().IsRegular() && ValidID(id) {
			out = append(out, id)
		}
	}
	return out
}

// List is the snapshots kept, the newest first. One that cannot be read
// is listed with its id and kind only, and Error saying why.
func (s *Store) List() []Listed {
	ids := s.ids()
	slices.SortFunc(ids, func(a, b string) int { return strings.Compare(b, a) })
	out := make([]Listed, 0, len(ids))
	for _, id := range ids {
		snap, size, err := s.open(id)
		if err != nil {
			out = append(out, Listed{Manifest: Manifest{ID: id, Kind: kindOf(id)}, Error: err.Error()})
			continue
		}
		snap.Bytes = size
		snap.Manifest.ID = id // the file's name is what it is called by
		out = append(out, Listed{Manifest: snap.Manifest})
	}
	return out
}

// Listed is a snapshot as List lists it.
type Listed struct {
	Manifest
	Error string `json:"error,omitempty"`
}

// Open reads the snapshot id back, checked.
func (s *Store) Open(id string) (*Snapshot, error) {
	snap, size, err := s.open(id)
	if err != nil {
		return nil, err
	}
	snap.Bytes = size
	snap.Manifest.ID = id
	return snap, nil
}

// ErrNotFound means there is no snapshot by that id.
var ErrNotFound = errors.New("no such snapshot")

func (s *Store) open(id string) (*Snapshot, int64, error) {
	if !ValidID(id) {
		return nil, 0, ErrNotFound
	}
	f, err := os.Open(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	snap, err := Read(io.LimitReader(f, MaxBytes+1<<20))
	return snap, st.Size(), err
}

// Delete removes the snapshot id.
func (s *Store) Delete(id string) error {
	if !ValidID(id) {
		return ErrNotFound
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	err = os.Remove(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

// Daily makes the day's snapshot when none was made today (UTC) and the
// files differ from the newest snapshot kept: one a day at most, none for
// a day nothing changed. Several workers on one data directory make it
// once. made is false when there was none to make.
func (s *Store) Daily(files map[string][]byte) (m Manifest, made bool, err error) {
	unlock, err := s.lock()
	if err != nil {
		return Manifest{}, false, err
	}
	defer unlock()
	ids := s.ids()
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	today := s.now().UTC().Format("20060102")
	for _, id := range ids {
		if kindOf(id) == KindDaily && strings.HasPrefix(id, today) {
			return Manifest{}, false, nil
		}
	}
	for _, id := range ids { // the newest that reads
		if snap, _, err := s.open(id); err == nil {
			if snap.Digest == Digest(files) {
				return Manifest{}, false, nil
			}
			break
		}
	}
	m, err = s.create(KindDaily, "", "tempeh", "", files)
	return m, err == nil, err
}

func fileThere(p string) bool {
	_, err := os.Stat(p)
	return !errors.Is(err, os.ErrNotExist)
}

// writeAtomic writes a new file and renames it into place: a snapshot is
// there whole or not at all.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp, 0o640)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
	}
	return werr
}

// MaxImport bounds an archive taken in, as it comes (gzipped).
const MaxImport = MaxBytes + 1<<20

// Import keeps an archive an export made (elsewhere, or long ago) as a
// snapshot of its own, read and checked whole first. It keeps its name
// and, in From, where it came from; sealed secrets stay sealed.
func (s *Store) Import(r io.Reader, by string) (Manifest, error) {
	snap, err := Read(io.LimitReader(r, MaxImport))
	if err != nil {
		return Manifest{}, err
	}
	from := snap.ID
	if snap.Node != "" {
		from += " on " + snap.Node
	}
	if snap.Version != "" {
		from += " with tempeh " + snap.Version
	}
	name := clip(snap.Name)
	from = clip(from)
	unlock, err := s.lock()
	if err != nil {
		return Manifest{}, err
	}
	defer unlock()
	return s.create(KindImported, name, by, from, snap.files)
}

// Export writes snap as an archive to take elsewhere: as it is kept, with
// sealed (Seal's) in place of any secrets it held when sealed is not nil.
func Export(w io.Writer, snap *Snapshot, sealed []byte) error {
	files := make(map[string][]byte, len(snap.files)+1)
	for p, b := range snap.files {
		if p != SecretsPath || sealed == nil {
			files[p] = b
		}
	}
	if sealed != nil {
		files[SecretsPath] = sealed
	}
	m := snap.Manifest
	m.Files, m.Bytes = nil, 0
	// Read back before it goes: an export is one an import takes, or none.
	var buf bytes.Buffer
	if err := Write(&buf, m, files); err != nil {
		return err
	}
	if buf.Len() > MaxImport {
		return errors.New("the export would be larger than an import takes")
	}
	if _, err := Read(bytes.NewReader(buf.Bytes())); err != nil {
		return fmt.Errorf("the export would not be taken in: %w", err)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// clip makes text from elsewhere a name: one line, MaxName at most.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	if r := []rune(strings.TrimSpace(s)); len(r) > MaxName {
		return string(r[:MaxName])
	}
	return strings.TrimSpace(s)
}
