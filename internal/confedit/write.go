package confedit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/flock"
)

// Writer changes the config file tempeh runs with: one change at a time,
// under a lock, on the file as it is now (an edit made by hand a moment
// ago is the base), checked as tempeh would load it, with the version
// before kept.
type Writer struct {
	Path string // tempeh.yaml
	// History is where earlier versions and the lock are kept: a directory
	// tempeh may write (under /data); "" keeps no versions and locks next
	// to the file.
	History string
	Keep    int // versions kept (DefaultKeep, 50)
	// Validate loads a candidate file as tempeh would (config.Load), and
	// says why it would not start with it.
	Validate func(path string) error
}

// Change is one edit: Set a path to Value, Delete a path, Append an Item
// to the list at a path, Remove the items of a list that Match, or Replace
// the one item of a list that Match with Item, where it stands.
type Change struct {
	Set, Delete, Append, Remove, Replace []string
	Value, Item                          any
	// Text, with a Set of one top-level key, is that setting as a section
	// of a file holds it (Section): written as it is there, comments and
	// all, rather than Value written anew.
	Text  string
	Match func(*yaml.Node) bool
	// Unique appends Item only when the list holds no item Match takes
	// (or, without Match, none equal to it): a change that may come twice
	// is made once.
	Unique bool
	// Expect, when set, is the version (ValueVersion) the value at Set or
	// Delete, or the list at Replace or Remove, must have now: an editor's
	// change made on what it read, which someone changed since (by hand,
	// another admin), fails with ErrChanged and changes nothing.
	Expect string
}

// versioned is the path whose version Expect names and Result.Versions
// says: nil for Append, whose callers make it once (Unique) instead.
func (c Change) versioned() []string {
	switch {
	case c.Set != nil:
		return c.Set
	case c.Delete != nil:
		return c.Delete
	case c.Replace != nil:
		return c.Replace
	case c.Remove != nil:
		return c.Remove
	}
	return nil
}

// Result says what a change did.
type Result struct {
	Changed bool
	Diff    string // the lines that changed, - and +, with two of context
	Backup  string // the version before, in History
	// Versions are those of the values the changes Set or Deleted, as they
	// are now (ValueVersion), one per change, "" for the others: read under
	// the lock, so no later change is in them.
	Versions []string
}

// ErrNotWritable means tempeh may not write the file: mounted read-only,
// or owned by someone else. Nothing was changed.
var ErrNotWritable = errors.New("tempeh.yaml is not writable")

// Writable says whether the file can be changed, and if not, why.
func (w *Writer) Writable() error {
	st, err := os.Stat(w.Path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrNotWritable, w.Path)
	}
	f, err := os.OpenFile(w.Path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	return f.Close()
}

func (w *Writer) lockPath() string {
	if w.History != "" {
		return filepath.Join(w.History, ".config.lock")
	}
	return filepath.Join(filepath.Dir(w.Path), "."+filepath.Base(w.Path)+".lock")
}

// Apply makes the changes, in order, as one: all of them or none.
func (w *Writer) Apply(changes ...Change) (Result, error) {
	if w.History != "" {
		if err := os.MkdirAll(w.History, 0o750); err != nil {
			return Result{}, err
		}
	}
	unlock, err := flock.Lock(w.lockPath())
	if err != nil {
		return Result{}, fmt.Errorf("locking the config: %w", err)
	}
	defer unlock()
	if err := w.Writable(); err != nil {
		return Result{}, err
	}
	before, err := os.ReadFile(w.Path)
	if err != nil {
		return Result{}, err
	}
	d, err := Parse(before)
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", w.Path, err)
	}
	res, after, err := w.plan(before, d, changes)
	if err != nil || !res.Changed {
		return res, err // unchanged: still the versions
	}
	if w.History != "" {
		if res.Backup, err = w.backup(before); err != nil {
			return Result{}, fmt.Errorf("keeping the version before: %w", err)
		}
	}
	if err := w.write(after); err != nil {
		return Result{}, err
	}
	w.stamp()
	return res, nil
}

func (c Change) apply(d *Doc) error {
	switch {
	case c.Set != nil && c.Text != "":
		if len(c.Set) != 1 {
			return errors.New("a section is a top-level setting")
		}
		return d.SetSection(c.Set[0], c.Text)
	case c.Set != nil:
		return d.Set(c.Set, c.Value)
	case c.Delete != nil:
		return d.Delete(c.Delete)
	case c.Append != nil:
		if c.Unique && d.holds(c.Append, c.Item, c.Match) {
			return nil
		}
		return d.Append(c.Append, c.Item)
	case c.Remove != nil:
		if c.Match == nil {
			return errors.New("a Remove without Match")
		}
		_, err := d.Remove(c.Remove, c.Match)
		return err
	case c.Replace != nil:
		if c.Match == nil {
			return errors.New("a Replace without Match")
		}
		return d.ReplaceItem(c.Replace, c.Match, c.Item)
	}
	return errors.New("an empty change")
}

// check loads the candidate as tempeh would, from a file beside the
// versions (or the system's temporary directory).
func (w *Writer) check(data []byte) error {
	dir := w.History
	if dir == "" {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(dir, ".candidate-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := w.Validate(f.Name()); err != nil {
		return fmt.Errorf("tempeh.yaml would not load: %w", err)
	}
	return nil
}

// backup keeps the version before as tempeh.yaml.<time>, and only the
// newest Keep of them.
func (w *Writer) backup(data []byte) (string, error) {
	name := filepath.Join(w.History, filepath.Base(w.Path)+"."+time.Now().UTC().Format("20060102T150405.000000000Z"))
	if err := os.WriteFile(name, data, 0o640); err != nil {
		return "", err
	}
	keep := w.Keep
	if keep <= 0 {
		keep = DefaultKeep
	}
	old, _ := filepath.Glob(filepath.Join(w.History, filepath.Base(w.Path)+".2*"))
	sort.Strings(old) // the time sorts as text
	for len(old) > keep {
		os.Remove(old[0])
		old = old[1:]
	}
	return name, nil
}

// rename is os.Rename; tests replace it.
var rename = os.Rename

// write replaces the file: a new file renamed over it, so a reader never
// sees half of it; where that cannot work (a file bind-mounted on its
// own, a directory tempeh may not write), the file is written over in
// place, with the version before kept.
func (w *Writer) write(data []byte) error {
	mode := os.FileMode(0o640)
	if st, err := os.Stat(w.Path); err == nil {
		mode = st.Mode().Perm()
	}
	if f, err := os.CreateTemp(filepath.Dir(w.Path), "."+filepath.Base(w.Path)+".*"); err == nil {
		tmp := f.Name()
		_, werr := f.Write(data)
		if werr == nil {
			werr = f.Sync()
		}
		cerr := f.Close()
		if werr == nil && cerr == nil {
			if err := os.Chmod(tmp, mode); err == nil {
				if err := rename(tmp, w.Path); err == nil {
					return nil
				}
			}
		}
		os.Remove(tmp)
	}
	f, err := os.OpenFile(w.Path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Diff lists the lines that changed between two versions, - for one
// that went and + for one that came, with two lines of context and @@
// with the line number before each part; 200 lines at most.
func Diff(before, after []byte) string {
	a := strings.Split(strings.TrimSuffix(string(before), "\n"), "\n")
	b := strings.Split(strings.TrimSuffix(string(after), "\n"), "\n")
	// Shared head and tail first: an edit touches a few lines.
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head && a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}
	all := make([]string, 0, len(a)+len(b))
	for _, l := range a[:head] {
		all = append(all, " "+l)
	}
	all = append(all, diffLines(a[head:len(a)-tail], b[head:len(b)-tail])...)
	for _, l := range a[len(a)-tail:] {
		all = append(all, " "+l)
	}
	// Each change with two lines around it; the lines between two
	// changes further apart are left out, under @@ with where it goes on.
	keep := make([]bool, len(all))
	for i, op := range all {
		if op[0] != ' ' {
			for j := max(0, i-2); j <= min(len(all)-1, i+2); j++ {
				keep[j] = true
			}
		}
	}
	var out []string
	line, gap := 1, true // the line of before the next op stands at
	for i, op := range all {
		if keep[i] {
			if gap {
				out = append(out, fmt.Sprintf("@@ line %d", line))
			}
			out = append(out, op)
		}
		gap = !keep[i]
		if op[0] == ' ' || op[0] == '-' {
			line++
		}
	}
	if len(out) > 200 {
		out = append(out[:200], fmt.Sprintf("... %d lines more", len(out)-200))
	}
	return strings.Join(out, "\n")
}

// diffLines is a line diff by longest common subsequence, for the few
// lines between the shared head and tail. Two edits far apart in a long
// file leave too many lines between them for that table; they go to
// myers, which costs by the number of edits. A change of more than
// maxEdits lines is told by its size only: listing every line between
// as changed would show untouched parts of the file, secrets written
// there included, as if they were the change.
func diffLines(a, b []string) []string {
	if len(a)*len(b) > 4_000_000 {
		if ops, ok := myers(a, b, maxEdits); ok {
			return ops
		}
		return []string{fmt.Sprintf("... %d lines went and %d came, too many to list", len(a), len(b))}
	}
	t := make([][]int, len(a)+1)
	for i := range t {
		t[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				t[i][j] = t[i+1][j+1] + 1
			} else {
				t[i][j] = max(t[i+1][j], t[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, " "+a[i])
			i++
			j++
		case i < len(a) && (j == len(b) || t[i+1][j] >= t[i][j+1]):
			out = append(out, "-"+a[i]) // what went before what came, as diff writes it
			i++
		default:
			out = append(out, "+"+b[j])
			j++
		}
	}
	return out
}

// maxEdits is the most lines myers lets change: a dashboard edit touches
// a few, and the search keeps a row of 2*maxEdits+3 per edit.
const maxEdits = 500

// myers is the shortest line diff of a and b (Myers 1986), in the form
// diffLines writes; false when it takes more than limit edits.
func myers(a, b []string, limit int) ([]string, bool) {
	n, m := len(a), len(b)
	off := limit + 1
	v := make([]int, 2*limit+3)
	var trace [][]int
	for d := 0; d <= limit; d++ {
		trace = append(trace, slices.Clone(v))
		for k := -d; k <= d; k += 2 {
			x := v[off+k-1] + 1 // a line of a went
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1] // a line of b came
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x, y = x+1, y+1
			}
			v[off+k] = x
			if x >= n && y >= m {
				return myersOps(trace, a, b, off), true
			}
		}
	}
	return nil, false
}

// myersOps walks myers' trace back from the end to the start.
func myersOps(trace [][]int, a, b []string, off int) []string {
	x, y := len(a), len(b)
	var out []string
	for d := len(trace) - 1; d >= 0; d-- {
		v := trace[d]
		k := x - y
		prev := k - 1
		if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
			prev = k + 1
		}
		px := v[off+prev]
		py := px - prev
		for x > px && y > py {
			out = append(out, " "+a[x-1])
			x, y = x-1, y-1
		}
		if d > 0 {
			if x == px {
				out = append(out, "+"+b[y-1])
			} else {
				out = append(out, "-"+a[x-1])
			}
			x, y = px, py
		}
	}
	slices.Reverse(out)
	return out
}

// Keys lists the keys of the mapping at path as the file writes them now
// (a host may be written in capitals there, or quoted): nil when there is
// none.
func (w *Writer) Keys(path []string) ([]string, error) {
	data, err := os.ReadFile(w.Path)
	if err != nil {
		return nil, err
	}
	d, err := Parse(data)
	if err != nil {
		return nil, err
	}
	n, _ := d.at(path)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil
	}
	var out []string
	for i := 0; i+1 < len(n.Content); i += 2 {
		out = append(out, n.Content[i].Value)
	}
	return out, nil
}

// versionFile is where a write leaves when it wrote, in History: the other
// workers on the data directory read it to take the change up, which a
// change made by hand does not ask of them.
func (w *Writer) versionFile() string {
	if w == nil || w.History == "" {
		return ""
	}
	return filepath.Join(w.History, ".written")
}

// Version says when tempeh last wrote the file, "" before it did.
func (w *Writer) Version() string {
	if f := w.versionFile(); f != "" {
		b, _ := os.ReadFile(f)
		return string(b)
	}
	return ""
}

func (w *Writer) stamp() {
	if f := w.versionFile(); f != "" {
		_ = os.WriteFile(f, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o640)
	}
}

// holds reports whether the list at path has an item match takes, or
// without match one equal to item.
func (d *Doc) holds(path []string, item any, match func(*yaml.Node) bool) bool {
	n, _ := d.at(path)
	if n == nil || n.Kind != yaml.SequenceNode {
		return false
	}
	want, err := normal(item)
	if err != nil {
		return false
	}
	for _, c := range n.Content {
		if match != nil {
			if match(c) {
				return true
			}
			continue
		}
		var v any
		if c.Decode(&v) == nil {
			if got, err := normal(v); err == nil && reflect.DeepEqual(got, want) {
				return true
			}
		}
	}
	return false
}

// ErrChanged means the value a change expected (Change.Expect) is not
// what the file holds now: someone changed it since it was read. Nothing
// was changed.
var ErrChanged = errors.New("tempeh.yaml changed since it was read")

// plan makes the changes on d, a parse of before, and checks the outcome
// as tempeh would load it: what Apply writes, and Plan shows.
func (w *Writer) plan(before []byte, d *Doc, changes []Change) (Result, []byte, error) {
	for _, c := range changes {
		if c.Expect != "" {
			path := c.versioned()
			if path == nil {
				return Result{}, nil, errors.New("an Expect on an Append")
			}
			if v := ValueVersion(d, path); v != c.Expect {
				return Result{}, nil, fmt.Errorf("%w: %s", ErrChanged, strings.Join(path, "."))
			}
		}
		if err := c.apply(d); err != nil {
			return Result{}, nil, err
		}
	}
	versions := make([]string, len(changes))
	for i, c := range changes {
		if path := c.versioned(); path != nil {
			versions[i] = ValueVersion(d, path)
		}
	}
	after := d.Bytes()
	if bytes.Equal(before, after) {
		return Result{Versions: versions}, after, nil
	}
	if w.Validate != nil {
		if err := w.check(after); err != nil {
			return Result{}, nil, err
		}
	}
	return Result{Changed: true, Diff: Diff(before, after), Versions: versions}, after, nil
}

// Plan says what Apply would do, without writing: the diff, and the file
// as it would be, checked as tempeh would load it.
func (w *Writer) Plan(changes ...Change) (Result, []byte, error) {
	if w.History != "" {
		if err := os.MkdirAll(w.History, 0o750); err != nil {
			return Result{}, nil, err
		}
	}
	before, err := os.ReadFile(w.Path)
	if err != nil {
		return Result{}, nil, err
	}
	d, err := Parse(before)
	if err != nil {
		return Result{}, nil, fmt.Errorf("%s: %w", w.Path, err)
	}
	return w.plan(before, d, changes)
}

// Get decodes the value at path into out, and says its version
// (ValueVersion): what an editor sends back as Change.Expect.
func (w *Writer) Get(path []string, out any) (found bool, version string, err error) {
	data, err := os.ReadFile(w.Path)
	if err != nil {
		return false, "", err
	}
	d, err := Parse(data)
	if err != nil {
		return false, "", fmt.Errorf("%s: %w", w.Path, err)
	}
	found, err = d.Get(path, out)
	return found, ValueVersion(d, path), err
}

// ValueVersion is a short hash of the value at path as it decodes (its
// keys sorted, comments and layout aside), or "absent".
func ValueVersion(d *Doc, path []string) string {
	var v any
	found, err := d.Get(path, &v)
	if err != nil || !found {
		return "absent"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "odd"
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// DefaultKeep is how many versions before are kept without Writer.Keep:
// rule modes and other small changes share them with routes.
const DefaultKeep = 50

// Version is an earlier version of the file kept in History.
type Version struct {
	Name string    // its file name there, as Result.Backup names it
	At   time.Time // when the change after it was made
}

// Versions are the earlier versions kept, the newest first.
func (w *Writer) Versions() []Version {
	if w.History == "" {
		return nil
	}
	names, _ := filepath.Glob(filepath.Join(w.History, filepath.Base(w.Path)+".2*"))
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	out := make([]Version, 0, len(names))
	for _, n := range names {
		base := filepath.Base(n)
		at, err := time.Parse("20060102T150405.000000000Z", strings.TrimPrefix(base, filepath.Base(w.Path)+"."))
		if err != nil {
			continue
		}
		out = append(out, Version{Name: base, At: at})
	}
	return out
}

// GetIn decodes the value at path in an earlier version (one Versions
// names) into out.
func (w *Writer) GetIn(version string, path []string, out any) (bool, error) {
	if w.History == "" || version != filepath.Base(version) || !strings.HasPrefix(version, filepath.Base(w.Path)+".2") {
		return false, errors.New("no such version")
	}
	data, err := os.ReadFile(filepath.Join(w.History, version))
	if err != nil {
		return false, errors.New("no such version")
	}
	d, err := Parse(data)
	if err != nil {
		return false, err
	}
	return d.Get(path, out)
}
