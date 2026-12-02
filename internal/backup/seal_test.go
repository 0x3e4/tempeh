package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSeal(t *testing.T) {
	box, err := Seal([]byte(`{"notify.key":"k"}`), "correct horse battery", "digest-a", "20261202T101500Z-manual")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, []byte("notify.key")) {
		t.Fatal("sealed in the clear")
	}
	plain, info, err := Unseal(box, "correct horse battery", "digest-a")
	if err != nil || string(plain) != `{"notify.key":"k"}` || info.Of != "20261202T101500Z-manual" || time.Since(info.At) > time.Minute {
		t.Fatal(string(plain), info, err)
	}
	if i, err := Info(box); err != nil || i.Of != info.Of {
		t.Fatal(i, err)
	}
	if _, _, err := Unseal(box, "wrong horse battery", "digest-a"); !errors.Is(err, ErrPassphrase) {
		t.Fatal("another passphrase:", err)
	}
	if _, _, err := Unseal(box, "correct horse battery", "digest-b"); !errors.Is(err, ErrPassphrase) {
		t.Fatal("in an archive of another setup:", err)
	}
	if _, err := Seal([]byte("x"), "short", "d", ""); err == nil {
		t.Fatal("a short passphrase")
	}
	var s map[string]any
	json.Unmarshal(box, &s)
	change := func(k string, v any) []byte {
		c := map[string]any{}
		for kk, vv := range s {
			c[kk] = vv
		}
		c[k] = v
		b, _ := json.Marshal(c)
		return b
	}
	// What the seal says of itself is bound: another origin or time does
	// not open.
	for k, v := range map[string]any{"of": "20250101T000000Z-manual", "at": "2025-01-01T00:00:00Z"} {
		if _, _, err := Unseal(change(k, v), "correct horse battery", "digest-a"); !errors.Is(err, ErrPassphrase) {
			t.Errorf("%s changed: %v", k, err)
		}
	}
	// A seal asking for more than Seal makes, or of another kind, is
	// refused before scrypt runs.
	for k, v := range map[string]any{"n": 1 << 18, "p": 2, "r": 64, "kdf": "argon2", "v": 2} {
		if _, _, err := Unseal(change(k, v), "correct horse battery", "digest-a"); err == nil || errors.Is(err, ErrPassphrase) {
			t.Errorf("%s=%v: %v", k, v, err)
		}
	}
}

func TestExportImport(t *testing.T) {
	src, dir := sources(t)
	files, _ := Collect(src)
	here := &Store{Dir: filepath.Join(dir, "here"), Version: "0.38.0", Node: "a"}
	m, err := here.Create(KindManual, "before the move", "ops@example.com", files)
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := here.Open(m.ID)
	box, _ := Seal([]byte("{}"), "correct horse battery", snap.Digest, snap.ID)
	var buf bytes.Buffer
	if err := Export(&buf, snap, box); err != nil {
		t.Fatal(err)
	}
	there := &Store{Dir: filepath.Join(dir, "there"), Version: "0.39.0"}
	im, err := there.Import(bytes.NewReader(buf.Bytes()), "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if im.Kind != KindImported || im.Name != "before the move" || im.By != "admin@example.com" ||
		!strings.Contains(im.From, m.ID) || !strings.Contains(im.From, "on a") || im.Digest != m.Digest {
		t.Fatalf("%+v", im)
	}
	got, _ := there.Open(im.ID)
	if b, ok := got.File(SecretsPath); !ok || !bytes.Equal(b, box) {
		t.Fatal("the sealed secrets did not come along")
	}
	// Made here, a snapshot holds no secrets.
	if _, err := here.Create(KindManual, "", "", got.Files()); err == nil {
		t.Fatal("a manual snapshot with secrets")
	}
	// What is no archive, or one changed on the way, is not taken.
	bad := append([]byte{}, buf.Bytes()...)
	bad[len(bad)/2] ^= 0xff
	if _, err := there.Import(bytes.NewReader(bad), ""); err == nil {
		t.Fatal("a changed archive")
	}
	if _, err := there.Import(strings.NewReader("hosts: []\n"), ""); err == nil {
		t.Fatal("not an archive")
	}
	// A name from elsewhere is made one line.
	var b2 bytes.Buffer
	snap.Name = "two\nlines\x00" + strings.Repeat("é", 300)
	if err := Export(&b2, snap, nil); err != nil {
		t.Fatal(err)
	}
	im2, err := there.Import(&b2, "")
	if err != nil || strings.ContainsAny(im2.Name, "\n\x00") || len([]rune(im2.Name)) > MaxName {
		t.Fatalf("%q %v", im2.Name, err)
	}
	// An export an import would refuse is not made: sealed secrets past a
	// file's bound.
	if err := Export(&bytes.Buffer{}, snap, make([]byte, MaxFileBytes+1)); err == nil {
		t.Fatal("an export over the bound")
	}
}
