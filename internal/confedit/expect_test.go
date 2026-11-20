package confedit

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// A change made on what an editor read goes in while the value is still
// what it read; once someone changed it, nothing changes. The version
// does not care for comments or layout.
func TestExpect(t *testing.T) {
	w := writer(t, "routes:\n  a.example: {upstream: http://a:1}  # the shop\n")
	var v any
	found, ver, err := w.Get([]string{"routes", "a.example"}, &v)
	if err != nil || !found || ver == "absent" {
		t.Fatalf("get: %v %v %q", found, err, ver)
	}
	before, _ := os.ReadFile(w.Path)

	// Someone changes it by hand meanwhile.
	if err := os.WriteFile(w.Path, []byte("routes:\n  a.example: {upstream: http://b:1}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	_, err = w.Apply(Change{Set: []string{"routes", "a.example"}, Value: map[string]any{"upstream": "http://c:1"}, Expect: ver})
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("a stale change: %v", err)
	}
	if got, _ := os.ReadFile(w.Path); !strings.Contains(string(got), "http://b:1") {
		t.Fatalf("the file changed: %s", got)
	}

	// The same value, written otherwise, has the same version.
	if err := os.WriteFile(w.Path, before, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.Path, []byte("routes:\n  a.example:\n    upstream: http://a:1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Apply(Change{Set: []string{"routes", "a.example"}, Value: map[string]any{"upstream": "http://c:1"}, Expect: ver}); err != nil {
		t.Fatalf("a change on what was read: %v", err)
	}
	// A new key: expected absent.
	if _, err := w.Apply(Change{Set: []string{"routes", "b.example"}, Value: map[string]any{"upstream": "http://d:1"}, Expect: "absent"}); err != nil {
		t.Fatalf("a new key: %v", err)
	}
	if _, err := w.Apply(Change{Set: []string{"routes", "b.example"}, Value: map[string]any{"upstream": "http://e:1"}, Expect: "absent"}); !errors.Is(err, ErrChanged) {
		t.Fatalf("a key someone added meanwhile: %v", err)
	}
}

// Plan shows what Apply would write, checked, and writes nothing.
func TestPlan(t *testing.T) {
	w := writer(t, "hosts: [a.example]\n")
	res, after, err := w.Plan(Change{Append: []string{"hosts"}, Item: "b.example"})
	if err != nil || !res.Changed || !strings.Contains(string(after), "b.example") || !strings.Contains(res.Diff, "+hosts") {
		t.Fatalf("plan: %+v %v\n%s", res, err, after)
	}
	if got, _ := os.ReadFile(w.Path); strings.Contains(string(got), "b.example") {
		t.Fatal("Plan wrote the file")
	}
	if _, _, err := w.Plan(Change{Append: []string{"hosts"}, Item: "b"}, Change{Append: []string{"hosts"}, Item: "c"}, Change{Append: []string{"hosts"}, Item: "d"}); err == nil {
		t.Fatal("a plan that would not load")
	}
}
