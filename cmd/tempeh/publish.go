package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

const rulesUsage = `usage:
  tempeh rules keygen -o KEYFILE                     make a signing key, print its public half
  tempeh rules sign -key KEYFILE -name NAME [-key OLDKEY] [-known FILE] -o release.json FILES...
                                                     publish policy files as one signed file
  tempeh rules verify -key ed25519:... FILE          check a published file and list what is in it`

// cmdRules publishes policy rules for others to subscribe to
// (rule_sources).
func cmdRules(args []string) error {
	if len(args) == 0 {
		return errors.New(rulesUsage)
	}
	switch args[0] {
	case "keygen":
		return rulesKeygen(args[1:])
	case "sign":
		return rulesSign(args[1:])
	case "verify":
		return rulesVerify(args[1:])
	}
	return errors.New(rulesUsage)
}

func rulesKeygen(args []string) error {
	fs := flag.NewFlagSet("rules keygen", flag.ExitOnError)
	out := fs.String("o", "", "file for the private key; an existing one is never overwritten")
	fs.Parse(args)
	if *out == "" {
		return errors.New(rulesUsage)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "private key: %s (keep it off servers, and a copy somewhere safe)\npublic key, for rule_sources:\n", *out)
	fmt.Println(rulesource.KeyText(pub))
	return nil
}

func rulesSign(args []string) error {
	fs := flag.NewFlagSet("rules sign", flag.ExitOnError)
	var keys pathList
	fs.Var(&keys, "key", "private key (repeatable: while subscribers move to a new key, sign with both)")
	name := fs.String("name", "", "the publisher's name, lowercase letters, digits and -")
	known := fs.String("known", "", "checksums of files published earlier, one '<sha256>  <pack>.yaml' a line")
	out := fs.String("o", "", "the published file; the one there gives the number to go on from")
	fs.Parse(args)
	if len(keys) == 0 || *name == "" || *out == "" || fs.NArg() == 0 {
		return errors.New(rulesUsage)
	}
	var privs []ed25519.PrivateKey
	var pubs []string
	for _, k := range keys {
		p, err := rulesource.ReadPrivateKey(k)
		if err != nil {
			return err
		}
		privs, pubs = append(privs, p), append(pubs, rulesource.KeyText(p.Public().(ed25519.PublicKey)))
	}
	var prev *rulesource.Release
	switch data, err := os.ReadFile(*out); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		// Its number is what subscribers have seen: starting over would
		// make every release after it look old to them.
		if prev, _, err = rulesource.Open(data, pubs); err != nil {
			return fmt.Errorf("%s is there, but %w", *out, err)
		}
	}
	var lines []string
	if *known != "" {
		data, err := os.ReadFile(*known)
		if err != nil {
			return err
		}
		lines = strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' || r == '\r' })
	}
	files, errs := policy.Expand(fs.Args())
	if len(errs) == 0 {
		_, errs = policy.LoadPaths(fs.Args())
	}
	if len(errs) > 0 {
		return fmt.Errorf("not signed: %w", errors.Join(errs...))
	}
	var packs []rulesource.Pack
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		packs = append(packs, rulesource.Pack{Name: strings.TrimSuffix(filepath.Base(f), filepath.Ext(f)), YAML: string(data)})
	}
	rel := rulesource.NewRelease(*name, version, packs, lines, prev, time.Now())
	if prev != nil && rel.Same(prev) {
		fmt.Printf("%s holds these rules already (release %d)\n", *out, prev.Sequence)
		return nil
	}
	data, err := rulesource.Sign(rel, privs...)
	if err != nil {
		return err
	}
	if len(data) > rulesource.MaxFile {
		return fmt.Errorf("not written: larger than the %d MB a subscriber takes", rulesource.MaxFile>>20)
	}
	if err := state.WriteFileAtomic(*out, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote release %d of %s to %s\n", rel.Sequence, rel.Name, *out)
	return printRelease(rel)
}

func rulesVerify(args []string) error {
	fs := flag.NewFlagSet("rules verify", flag.ExitOnError)
	key := fs.String("key", "", "the publisher's public key")
	fs.Parse(args)
	if *key == "" || fs.NArg() != 1 {
		return errors.New(rulesUsage)
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	rel, _, err := rulesource.Open(data, []string{*key})
	if err != nil {
		return err
	}
	fmt.Printf("release %d of %s, signed %s\n", rel.Sequence, clean(rel.Name), rel.Created.Format("2006-01-02"))
	return printRelease(rel)
}

// printRelease lists a release, and what in it a subscriber would not take
// or should look at.
func printRelease(rel *rulesource.Release) error {
	src := rulesource.Source{Name: rel.Name, Trust: rulesource.TrustReview}
	if own := (rulesource.Source{Preset: rel.Name}); own.Resolve() == nil {
		src = own
	}
	st, _ := rulesource.Plan(nil, src, rel, "", nil, nil)
	w := table()
	fmt.Fprintln(w, "PACK\tRULE\tACTION")
	for _, r := range st.Rules {
		spec, _ := rulesource.Spec(r.YAML)
		if spec.Action == "" {
			spec.Action = string(engine.ActionScore)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", r.Pack, clean(r.ID), clean(spec.Action))
	}
	w.Flush()
	for _, r := range st.Refused {
		fmt.Printf("only with trust: full, or not at all: %s%s: %s\n", clean(r.Pack), clean(r.ID), clean(r.Why))
	}
	return nil
}
