package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sources(t *testing.T) (Sources, string) {
	t.Helper()
	dir := t.TempDir()
	src := Sources{Config: filepath.Join(dir, "tempeh.yaml"), Policies: filepath.Join(dir, "policies"), Sigma: filepath.Join(dir, "sigma")}
	os.WriteFile(src.Config, []byte("hosts: [shop.example.com]  # the shop\n"), 0o640)
	os.MkdirAll(src.Policies, 0o750)
	os.WriteFile(filepath.Join(src.Policies, "block-x.yml"), []byte("rules:\n  - id: block-x\n"), 0o640)
	os.WriteFile(filepath.Join(src.Policies, "by-hand.yaml"), []byte("rules: []\n"), 0o640) // not tempeh's: left out
	os.WriteFile(filepath.Join(src.Policies, ".hidden.yml"), []byte("x"), 0o640)
	os.MkdirAll(filepath.Join(src.Policies, "sub"), 0o750)
	return src, dir
}

func TestCollectAndRoundTrip(t *testing.T) {
	src, dir := sources(t)
	files, err := Collect(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[ConfigPath] == nil || files[PoliciesDir+"block-x.yml"] == nil {
		t.Fatalf("collected %v", keys(files))
	}
	s := &Store{Dir: filepath.Join(dir, "backups"), Version: "0.38.0", Node: "a",
		Now: func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) }}
	m, err := s.Create(KindManual, " before the move ", "ops@example.com", files)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "20261202T100000Z-manual" || m.Name != "before the move" || m.By != "ops@example.com" || len(m.Files) != 2 || m.Bytes == 0 {
		t.Fatalf("%+v", m)
	}
	// A second in the same second gets its own id.
	m2, err := s.Create(KindManual, "", "", files)
	if err != nil || m2.ID != "20261202T100000Z-manual-2" {
		t.Fatal(m2.ID, err)
	}
	snap, err := s.Open(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := snap.File(ConfigPath); string(b) != "hosts: [shop.example.com]  # the shop\n" {
		t.Fatalf("%q", b)
	}
	if u := snap.Under(PoliciesDir); len(u) != 1 || u["block-x.yml"] == nil {
		t.Fatal(u)
	}
	if snap.Digest != m2.Digest || snap.Digest != Digest(files) {
		t.Fatal("the same files, another digest")
	}
	if l := s.List(); len(l) != 2 || l[0].ID != m2.ID {
		t.Fatalf("%+v", l)
	}
	if err := s.Delete(m2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(m2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	for _, id := range []string{"../tempeh", "20261202T100000Z-manual/../../x", "x", ""} {
		if _, err := s.Open(id); !errors.Is(err, ErrNotFound) {
			t.Fatal(id, err)
		}
		if err := s.Delete(id); !errors.Is(err, ErrNotFound) {
			t.Fatal(id, err)
		}
	}
	if _, err := s.Create("weekly", "", "", files); err == nil {
		t.Fatal("a kind there is none of")
	}
	if _, err := s.Create(KindManual, "two\nlines", "", files); err == nil {
		t.Fatal("a name over two lines")
	}
}

func TestRotateAndDaily(t *testing.T) {
	src, dir := sources(t)
	files, _ := Collect(src)
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	s := &Store{Dir: filepath.Join(dir, "backups"), Keep: 3, Now: func() time.Time { return now }}
	if _, err := s.Create(KindManual, "keep me", "", files); err != nil {
		t.Fatal(err)
	}
	// The same setup as the newest snapshot: no daily one.
	if _, made, err := s.Daily(files); made || err != nil {
		t.Fatal("a day nothing changed", made, err)
	}
	for day := 0; day < 5; day++ {
		now = now.Add(24 * time.Hour)
		files[ConfigPath] = append(files[ConfigPath], '#')
		if _, made, err := s.Daily(files); !made || err != nil {
			t.Fatal(day, made, err)
		}
		// Once a day at most, even when it changes again.
		files[ConfigPath] = append(files[ConfigPath], '#')
		if _, made, _ := s.Daily(files); made {
			t.Fatal("twice a day")
		}
	}
	var daily, manual int
	for _, l := range s.List() {
		switch l.Kind {
		case KindDaily:
			daily++
		case KindManual:
			manual++
		}
	}
	if daily != 3 || manual != 1 {
		t.Fatalf("daily %d manual %d: Keep counts the automatic ones, a manual one stays", daily, manual)
	}
}

// archive writes entries as they are, for archives Write would not make.
func archive(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		body := []byte(h.Linkname)
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
			h.Linkname = ""
		}
		tw.WriteHeader(&h)
		tw.Write(body)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestReadRefuses(t *testing.T) {
	good := func(files map[string][]byte) Manifest {
		var buf bytes.Buffer
		Write(&buf, Manifest{ID: "x", Kind: KindManual}, files)
		snap, err := Read(&buf)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Manifest
	}
	man := func(m Manifest) string { b, _ := json.Marshal(m); return string(b) }
	m := good(map[string][]byte{ConfigPath: []byte("hosts: []\n")})
	reg := func(name, body string) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o640, Linkname: body}
	}
	for name, data := range map[string][]byte{
		"not gzip":         []byte("hosts: []\n"),
		"no manifest":      archive(t, reg(ConfigPath, "hosts: []\n")),
		"manifest not 1st": archive(t, reg(ConfigPath, "hosts: []\n"), reg(ManifestPath, man(m))),
		"a later format": archive(t, reg(ManifestPath, strings.Replace(man(m), `"format":1`, `"format":9`, 1)),
			reg(ConfigPath, "hosts: []\n")),
		"another body":  archive(t, reg(ManifestPath, man(m)), reg(ConfigPath, "hosts: [evil.example.com]\n")),
		"a file more":   archive(t, reg(ManifestPath, man(m)), reg(ConfigPath, "hosts: []\n"), reg(PoliciesDir+"x.yml", "rules: []\n")),
		"a file less":   archive(t, reg(ManifestPath, man(m))),
		"twice":         archive(t, reg(ManifestPath, man(m)), reg(ConfigPath, "hosts: []\n"), reg(ConfigPath, "hosts: []\n")),
		"a way out":     archive(t, reg(ManifestPath, man(m)), reg("../tempeh.yaml", "hosts: []\n")),
		"absolute":      archive(t, reg(ManifestPath, man(m)), reg("/etc/tempeh/tempeh.yaml", "hosts: []\n")),
		"another place": archive(t, reg(ManifestPath, man(m)), reg("policies/../../x.yml", "x")),
		"a symlink": archive(t, reg(ManifestPath, man(m)),
			tar.Header{Name: ConfigPath, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		"a directory": archive(t, reg(ManifestPath, man(m)), tar.Header{Name: "policies/", Typeflag: tar.TypeDir}),
	} {
		if _, err := Read(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestReadBounds(t *testing.T) {
	// Small archives that unpack to more than a snapshot holds: one file
	// over its bound, and many within theirs over the whole's. The
	// manifest is one Read takes, so the bound is what refuses them.
	pack := func(files map[string]int) ([]byte, error) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		man := []byte(`{"format":1,"id":"x","kind":"manual"}`)
		tw.WriteHeader(&tar.Header{Name: ManifestPath, Typeflag: tar.TypeReg, Size: int64(len(man))})
		tw.Write(man)
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Size: int64(files[n])})
			tw.Write(make([]byte, files[n]))
		}
		tw.Close()
		gz.Close()
		if buf.Len() > 256<<10 {
			t.Fatalf("not small: %d", buf.Len())
		}
		_, err := Read(&buf)
		return buf.Bytes(), err
	}
	if _, err := pack(map[string]int{ConfigPath: MaxFileBytes + 1}); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatal("a file over the bound:", err)
	}
	many := map[string]int{}
	for i := 0; i <= MaxBytes/MaxFileBytes; i++ {
		many[PoliciesDir+"r"+strconv.Itoa(i)+".yml"] = MaxFileBytes
	}
	if _, err := pack(many); err == nil || !strings.Contains(err.Error(), "more than one may") {
		t.Fatal("files over the whole's bound:", err)
	}
	if _, err := Collect(Sources{Config: writeTemp(t, make([]byte, MaxFileBytes+1))}); err == nil {
		t.Fatal("collected a file over the bound")
	}
}

// Only the rule files tempeh wrote are taken: <id>.yml, and with Owned,
// those it says hold their rule; a large file put there by hand is passed
// over, not an error.
func TestCollectOwned(t *testing.T) {
	src, _ := sources(t)
	os.WriteFile(filepath.Join(src.Policies, "by-hand.yml"), []byte("rules:\n  - id: other\n"), 0o640)
	os.WriteFile(filepath.Join(src.Policies, "huge.yml"), make([]byte, MaxFileBytes+1), 0o640)
	src.Owned = func(dir, name string, data []byte) bool {
		return dir == PoliciesDir && strings.Contains(string(data), "id: "+strings.TrimSuffix(name, ".yml"))
	}
	files, err := Collect(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[PoliciesDir+"block-x.yml"] == nil {
		t.Fatalf("collected %v", keys(files))
	}
}

func writeTemp(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "tempeh.yaml")
	os.WriteFile(p, b, 0o640)
	return p
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
