// Package rulesource subscribes to policy rules others publish
// (rule_sources): the format they come in, one signed JSON file, what may
// be taken from it, and what a subscription brings into force.
package rulesource

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// FormatV1 names the format, in the file and in what is signed: a
// signature made for something else is none here.
const FormatV1 = "tempeh-rules/1"

// What a file may hold.
const (
	MaxFile  = 8 << 20
	maxPacks = 64
	maxRules = 5000
	maxKnown = 20000
)

// File is a published file. Release is the JSON of a Release as text, so
// what was signed is there to the byte, whoever formats the file again.
type File struct {
	Format     string      `json:"format"`
	Signatures []Signature `json:"signatures"`
	Release    string      `json:"release"`
}

// Signature is a key's over FormatV1, a line break and the release. A file
// may carry several: a publisher changing its key signs with both.
type Signature struct {
	Key string `json:"key"`
	Sig string `json:"sig"`
}

// Release is the rules as published at one time.
type Release struct {
	Name string `json:"name"`
	// Sequence grows with every release: an older one, signed all the
	// same, is not taken once a newer one was.
	Sequence int64     `json:"sequence"`
	Created  time.Time `json:"created"`
	// Tempeh is the version the rules were made with.
	Tempeh string `json:"tempeh,omitempty"`
	Packs  []Pack `json:"packs"`
	// Known are the files as they were published, now and earlier
	// ("<sha256>  <pack>.yaml"): one of these on disk is a copy nobody
	// changed, which a subscription to its pack stands in for.
	Known []string `json:"known,omitempty"`
}

// Pack is a policy file.
type Pack struct {
	Name string `json:"name"`
	YAML string `json:"yaml"`
}

const keyPrefix = "ed25519:"

var (
	packName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	knownLine = regexp.MustCompile(`^[0-9a-f]{64}  [a-z0-9][a-z0-9-]{0,63}\.yaml$`)
)

// ParseKey reads a public key, ed25519:<base64>.
func ParseKey(s string) (ed25519.PublicKey, error) {
	b, ok := strings.CutPrefix(s, keyPrefix)
	raw, err := base64.StdEncoding.DecodeString(b)
	if !ok || err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a key: it reads ed25519: and 32 bytes in base64, as tempeh rules keygen prints it")
	}
	return raw, nil
}

// KeyText is a public key as configurations write it.
func KeyText(k ed25519.PublicKey) string { return keyPrefix + base64.StdEncoding.EncodeToString(k) }

func signed(release string) []byte { return []byte(FormatV1 + "\n" + release) }

// Sign makes the published file of a release.
func Sign(rel *Release, keys ...ed25519.PrivateKey) ([]byte, error) {
	if err := rel.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(rel)
	if err != nil {
		return nil, err
	}
	f := File{Format: FormatV1, Release: string(b)}
	for _, k := range keys {
		f.Signatures = append(f.Signatures, Signature{Key: KeyText(k.Public().(ed25519.PublicKey)),
			Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(k, signed(f.Release)))})
	}
	out, err := json.MarshalIndent(f, "", " ")
	return append(out, '\n'), err
}

// Open checks that one of keys signed the file and reads its release. The
// release is not looked at before its signature is.
func Open(data []byte, keys []string) (rel *Release, text string, err error) {
	var f File
	if err := json.Unmarshal(data, &f); err != nil || f.Release == "" {
		return nil, "", errors.New("not a file of published rules")
	}
	if f.Format != FormatV1 {
		return nil, "", fmt.Errorf("published in the format %.40q, which this version of tempeh does not read", f.Format)
	}
	if !signedBy(f, keys) {
		return nil, "", errors.New("not signed with the source's key")
	}
	rel, err = ParseRelease(f.Release)
	return rel, f.Release, err
}

func signedBy(f File, keys []string) bool {
	for _, k := range keys {
		pub, err := ParseKey(k)
		if err != nil {
			continue
		}
		for _, s := range f.Signatures {
			if s.Key != KeyText(pub) {
				continue
			}
			if sig, err := base64.StdEncoding.DecodeString(s.Sig); err == nil && ed25519.Verify(pub, signed(f.Release), sig) {
				return true
			}
		}
	}
	return false
}

// ParseRelease reads a release whose signature was checked.
func ParseRelease(text string) (*Release, error) {
	var rel Release
	if err := json.Unmarshal([]byte(text), &rel); err != nil {
		return nil, fmt.Errorf("release: %w", err)
	}
	return &rel, rel.check()
}

func (r *Release) check() error {
	switch {
	case !sourceName.MatchString(r.Name):
		return errors.New("release: its name must be lowercase letters, digits and -")
	case r.Sequence < 1:
		return errors.New("release: without a sequence")
	case len(r.Packs) == 0 || len(r.Packs) > maxPacks:
		return fmt.Errorf("release: 1 to %d packs", maxPacks)
	case len(r.Known) > maxKnown:
		return errors.New("release: too many known files")
	}
	seen := map[string]bool{}
	for _, p := range r.Packs {
		if !packName.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("release: pack %.70q: its name must be lowercase letters, digits and -, and there once", p.Name)
		}
		seen[p.Name] = true
	}
	for _, k := range r.Known {
		if !knownLine.MatchString(k) {
			return errors.New("release: known holds something else than checksums")
		}
	}
	return nil
}

// KnownAs is a policy file as Known lists it. Line ends do not count: a
// checkout on Windows is the same file.
func KnownAs(pack string, data []byte) string {
	sum := sha256.Sum256([]byte(unixLines(string(data))))
	return hex.EncodeToString(sum[:]) + "  " + pack + ".yaml"
}

func unixLines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// NewRelease makes the release after prev (nil for the first) of packs:
// what was known stays known, with known and the packs' files added.
func NewRelease(name, version string, packs []Pack, known []string, prev *Release, now time.Time) *Release {
	rel := &Release{Name: name, Sequence: 1, Created: now.UTC().Truncate(time.Second), Tempeh: version}
	if prev != nil {
		rel.Sequence = prev.Sequence + 1
		known = append(slices.Clone(prev.Known), known...)
	}
	for _, p := range packs {
		p.YAML = unixLines(p.YAML)
		rel.Packs = append(rel.Packs, p)
		known = append(known, KnownAs(p.Name, []byte(p.YAML)))
	}
	slices.Sort(known)
	rel.Known = slices.Compact(known)
	return rel
}

// ReadPrivateKey reads a key tempeh rules keygen wrote.
func ReadPrivateKey(file string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New(file + ": not a PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New(file + ": not a private key")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New(file + ": not an ed25519 key")
	}
	return priv, nil
}

// Same reports whether two releases hold the same packs.
func (r *Release) Same(o *Release) bool { return r.Name == o.Name && slices.Equal(r.Packs, o.Packs) }
