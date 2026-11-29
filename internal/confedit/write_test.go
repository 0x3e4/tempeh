package confedit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

func writer(t *testing.T, src string) *Writer {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config", "tempeh.yaml")
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(src), 0o640); err != nil {
		t.Fatal(err)
	}
	return &Writer{Path: path, History: filepath.Join(dir, "data", "config-history"),
		Validate: func(p string) error {
			var m map[string]any
			data, _ := os.ReadFile(p)
			if err := yaml.Unmarshal(data, &m); err != nil {
				return err
			}
			if h, _ := m["hosts"].([]any); len(h) > 3 {
				return errors.New("hosts: at most 3 in this test")
			}
			return nil
		}}
}

func TestApply(t *testing.T) {
	w := writer(t, "# mine\nhosts: [a.example]  # the shop\n\nlisten:\n  http: ':8080'\n")
	res, err := w.Apply(Change{Append: []string{"hosts"}, Item: "b.example"}, Change{Set: []string{"rule_modes", "x"}, Value: "shadow"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(w.Path)
	want := "# mine\nhosts: [a.example, b.example]  # the shop\n\nlisten:\n  http: ':8080'\n\nrule_modes:\n  x: shadow\n"
	if string(got) != want {
		t.Fatalf("file:\n%s\nwant:\n%s", got, want)
	}
	if !res.Changed || !strings.Contains(res.Diff, "-hosts: [a.example]  # the shop\n+hosts: [a.example, b.example]  # the shop") ||
		!strings.Contains(res.Diff, "+rule_modes:") {
		t.Errorf("diff:\n%s", res.Diff)
	}
	if old, err := os.ReadFile(res.Backup); err != nil || !strings.Contains(string(old), "hosts: [a.example]  #") {
		t.Errorf("the version before: %v %s", err, old)
	}
	if st, _ := os.Stat(w.Path); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode().Perm())
	}

	// No change, no new version.
	res, err = w.Apply(Change{Set: []string{"rule_modes", "x"}, Value: "shadow"})
	if err != nil || res.Changed || res.Backup != "" {
		t.Errorf("an unchanged file: %+v %v", res, err)
	}

	// What tempeh would not load stays out, and the file as it was.
	before, _ := os.ReadFile(w.Path)
	if _, err := w.Apply(Change{Set: []string{"hosts"}, Value: []string{"a", "b", "c", "d"}}); err == nil || !strings.Contains(err.Error(), "would not load") {
		t.Errorf("an invalid change: %v", err)
	}
	if now, _ := os.ReadFile(w.Path); string(now) != string(before) {
		t.Errorf("the file changed with an invalid change")
	}
	// All changes or none.
	if _, err := w.Apply(Change{Set: []string{"rule_modes", "y"}, Value: "off"}, Change{Append: []string{"listen"}, Item: 1}); err == nil {
		t.Error("a change that cannot be made")
	}
	if now, _ := os.ReadFile(w.Path); string(now) != string(before) {
		t.Errorf("half of the changes were made")
	}
}

// Changes made at once each take the file as the one before left it.
func TestApplyTogether(t *testing.T) {
	w := writer(t, "rule_modes: {}\n")
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if _, err := w.Apply(Change{Set: []string{"rule_modes", "r" + string(rune('a'+i))}, Value: "shadow"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	d, _ := os.ReadFile(w.Path)
	var m struct {
		RuleModes map[string]string `yaml:"rule_modes"`
	}
	yaml.Unmarshal(d, &m)
	if len(m.RuleModes) != 12 {
		t.Errorf("%d of 12 changes:\n%s", len(m.RuleModes), d)
	}
	old, _ := filepath.Glob(filepath.Join(w.History, "tempeh.yaml.2*"))
	if len(old) != 12 {
		t.Errorf("%d versions kept, want 12", len(old))
	}
}

func TestKeep(t *testing.T) {
	w := writer(t, "x: 0\n")
	w.Keep = 3
	for i := 1; i <= 6; i++ {
		if _, err := w.Apply(Change{Set: []string{"x"}, Value: i}); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := filepath.Glob(filepath.Join(w.History, "tempeh.yaml.2*"))
	if len(old) != 3 {
		t.Fatalf("%d versions, want 3", len(old))
	}
	if d, _ := os.ReadFile(old[0]); string(d) != "x: 3\n" {
		t.Errorf("the oldest kept: %q", d)
	}
}

// Where the file cannot be replaced (a file bind-mounted on its own), it
// is written over in place.
func TestWriteInPlace(t *testing.T) {
	w := writer(t, "x: 0\n")
	defer func() { rename = os.Rename }()
	rename = func(string, string) error { return errors.New("device or resource busy") }
	if _, err := w.Apply(Change{Set: []string{"x"}, Value: 1}); err != nil {
		t.Fatal(err)
	}
	if d, _ := os.ReadFile(w.Path); string(d) != "x: 1\n" {
		t.Errorf("%q", d)
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(w.Path), ".tempeh.yaml.*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestNotWritable(t *testing.T) {
	w := writer(t, "x: 0\n")
	w.Path = filepath.Join(filepath.Dir(w.Path), "missing.yaml")
	if _, err := w.Apply(Change{Set: []string{"x"}, Value: 1}); !errors.Is(err, ErrNotWritable) {
		t.Errorf("a missing file: %v", err)
	}
	if err := (&Writer{Path: t.TempDir()}).Writable(); !errors.Is(err, ErrNotWritable) {
		t.Errorf("a directory: %v", err)
	}
}

func TestDiff(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\n"
	b := "a\nb\nc\nD\ne\nf\ng\nh\n"
	want := "@@ line 2\n b\n c\n-d\n+D\n e\n f\n g\n+h"
	if got := Diff([]byte(a), []byte(b)); got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
}

// myers finds as short a diff as the table does, and its lines rebuild
// both versions.
func TestMyers(t *testing.T) {
	cases := [][2]string{
		{"", "a"}, {"a", ""}, {"a b c", "a b c"}, {"a b c d", "a x c y"}, {"a b a b a", "b a b"},
		{"x y z", "p q r s"}, {"a a a b", "b a a a"}, {"1 2 3 4 5 6 7 8", "1 3 2 4 6 5 8 9"},
	}
	for _, c := range cases {
		a, b := strings.Fields(c[0]), strings.Fields(c[1])
		ops, ok := myers(a, b, 50)
		if !ok {
			t.Fatalf("%q: no diff", c)
		}
		var ra, rb []string
		edits := 0
		for _, op := range ops {
			switch op[0] {
			case ' ':
				ra, rb = append(ra, op[1:]), append(rb, op[1:])
			case '-':
				ra, edits = append(ra, op[1:]), edits+1
			case '+':
				rb, edits = append(rb, op[1:]), edits+1
			}
		}
		if strings.Join(ra, " ") != strings.Join(a, " ") || strings.Join(rb, " ") != strings.Join(b, " ") {
			t.Errorf("%q: %q rebuilds %q and %q", c, ops, ra, rb)
		}
		lcs := 0
		for _, op := range diffLines(a, b) {
			if op[0] != ' ' {
				lcs++
			}
		}
		if edits != lcs {
			t.Errorf("%q: %d edits, the table finds %d", c, edits, lcs)
		}
	}
	if _, ok := myers(strings.Fields("a b c d"), strings.Fields("e f g h"), 3); ok {
		t.Error("more edits than the limit")
	}
}

// Regression: two edits far apart in a long file listed every line
// between them as changed, secrets written there included.
func TestDiffFarApart(t *testing.T) {
	var lines []string
	for i := range 2500 {
		lines = append(lines, fmt.Sprintf("  key%d: value%d", i, i))
	}
	before := strings.Join(lines, "\n") + "\n"
	lines[0], lines[2400] = "  key0: changed", "  key2400: changed"
	d := Diff([]byte(before), []byte(strings.Join(lines, "\n")+"\n"))
	if strings.Contains(d, "value1200") || strings.Count(d, "\n-") != 2 || strings.Count(d, "\n+") != 2 {
		t.Errorf("diff:\n%s", d)
	}
	// Too many edits: the size only.
	var other []string
	for i := range 2500 {
		other = append(other, fmt.Sprintf("  other%d: x", i))
	}
	d = Diff([]byte(before), []byte(strings.Join(other, "\n")+"\n"))
	if strings.Contains(d, "value") || !strings.Contains(d, "too many to list") {
		t.Errorf("diff:\n%s", d)
	}
}
