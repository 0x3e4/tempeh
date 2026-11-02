// Package certs serves TLS certificates by the name a client asks for
// (SNI) and picks up renewed files without a restart.
package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Pair names a certificate chain and its key, both PEM files.
type Pair struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Files in each subdirectory of a Store's Dir, as certbot writes them.
const (
	DirCert = "fullchain.pem"
	DirKey  = "privkey.pem"
)

// Cert is a loaded certificate as metrics and logs show it.
type Cert struct {
	Name     string // the first name it covers
	Path     string
	NotAfter time.Time
}

// Store holds the certificates of the configured pairs and directory. A
// client gets the one for the name it asks for, else one whose wildcard
// covers the name, else the default.
type Store struct {
	log *slog.Logger

	mu      sync.Mutex // serializes Configure and Refresh
	def     *Pair      // nil: the first certificate is the default
	pairs   []Pair
	dir     string
	stamp   string                    // the files' state at the last full load
	failed  string                    // the files' state at the last failed one, warned about once
	last    map[Pair]*tls.Certificate // the last good load of each pair
	current atomic.Pointer[set]
}

type set struct {
	names    map[string][]*tls.Certificate // lower-case name or "*.domain"; latest expiry first
	fallback *tls.Certificate
	certs    []Cert
}

// New loads def (may be empty), pairs and every subdirectory of dir (may be
// empty) that holds fullchain.pem and privkey.pem. A pair that does not
// load is an error; so is having no certificate at all.
func New(def Pair, pairs []Pair, dir string, log *slog.Logger) (*Store, error) {
	s := &Store{log: log, last: map[Pair]*tls.Certificate{}}
	if err := s.Configure(def, pairs, dir); err != nil {
		return nil, err
	}
	return s, nil
}

// Static serves one certificate that no Refresh changes, such as a
// generated self-signed one, until Configure names files.
func Static(c tls.Certificate, log *slog.Logger) *Store {
	if c.Leaf == nil && len(c.Certificate) > 0 {
		c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
	}
	s := &Store{log: log}
	s.current.Store(build([]*tls.Certificate{&c}, []string{""}, nil))
	return s
}

// Configure replaces the pairs and directory and loads them. On an error
// the certificates served so far stay.
func (s *Store) Configure(def Pair, pairs []Pair, dir string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	oldDef, oldPairs, oldDir := s.def, s.pairs, s.dir
	s.def, s.pairs, s.dir = nil, slices.Clone(pairs), dir
	if def.Cert != "" {
		s.def = &def
	}
	if err := s.load(true); err != nil {
		s.def, s.pairs, s.dir = oldDef, oldPairs, oldDir
		return err
	}
	return nil
}

// Refresh loads the files again if any changed. A pair that does not load,
// say because its key was not written yet, keeps its last good certificate
// until a later Refresh.
func (s *Store) Refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return // Static
	}
	_ = s.load(false)
}

// Run calls Refresh every interval until ctx is done.
func (s *Store) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Refresh()
		}
	}
}

// GetCertificate is tls.Config's: the certificate for the name in hello
// that the client supports, the newest first.
func (s *Store) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	st := s.current.Load()
	name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	cands := st.names[name]
	if len(cands) == 0 {
		if i := strings.IndexByte(name, '.'); i > 0 {
			cands = st.names["*"+name[i:]]
		}
	}
	for _, c := range cands {
		if hello.SupportsCertificate(c) == nil {
			return c, nil
		}
	}
	if len(cands) > 0 {
		return cands[0], nil
	}
	return st.fallback, nil
}

// Covers reports whether a certificate other than the fallback is for
// name: one of its names, or a wildcard over it.
func (s *Store) Covers(name string) bool {
	st := s.current.Load()
	if st == nil {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(st.names[name]) > 0 {
		return true
	}
	i := strings.IndexByte(name, '.')
	return i > 0 && len(st.names["*"+name[i:]]) > 0
}

// Certs lists the certificates served, by path.
func (s *Store) Certs() []Cert {
	return s.current.Load().certs
}

// all lists the pairs to load, the default first, then the configured ones
// and the directory's in name order. A subdirectory without both files is
// not a certificate (certbot keeps a README next to them). A pair named
// twice is loaded once.
func (s *Store) all() ([]Pair, error) {
	var ps []Pair
	add := func(p Pair) {
		if !slices.Contains(ps, p) {
			ps = append(ps, p)
		}
	}
	if s.def != nil {
		add(*s.def)
	}
	for _, p := range s.pairs {
		add(p)
	}
	if s.dir == "" {
		return ps, nil
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("tls.dir: %w", err)
	}
	for _, e := range entries {
		p := Pair{Cert: filepath.Join(s.dir, e.Name(), DirCert), Key: filepath.Join(s.dir, e.Name(), DirKey)}
		if fileExists(p.Cert) && fileExists(p.Key) {
			add(p)
		}
	}
	return ps, nil
}

// fileExists follows links, as certbot's live directory is made of them.
func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// stampOf describes the files' state: a renewal changes it, whether it
// rewrites a file or points a link elsewhere. The link's target counts on
// its own, as two files written within a clock tick can share size and
// time.
func stampOf(ps []Pair) string {
	var b strings.Builder
	for _, p := range ps {
		for _, f := range []string{p.Cert, p.Key} {
			b.WriteString(f)
			if target, err := filepath.EvalSymlinks(f); err == nil && target != f {
				b.WriteString("\x00" + target)
			}
			if fi, err := os.Stat(f); err == nil {
				fmt.Fprintf(&b, "\x00%d\x00%d", fi.Size(), fi.ModTime().UnixNano())
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// load loads every pair whose files changed since the last load. Strict
// (at startup and on reload), a pair that does not load is an error and
// nothing changes; otherwise it keeps its last good certificate.
func (s *Store) load(strict bool) error {
	ps, err := s.all()
	if err != nil {
		if !strict {
			s.warnOnce(err.Error(), "certificates not reloaded", "err", err)
		}
		return err
	}
	stamp := stampOf(ps)
	if !strict && stamp == s.stamp {
		return nil
	}
	var (
		certs []*tls.Certificate
		paths []string
		errs  []error
	)
	fresh := map[Pair]*tls.Certificate{}
	for _, p := range ps {
		c, err := tls.LoadX509KeyPair(p.Cert, p.Key)
		if err == nil && c.Leaf == nil {
			err = errors.New("no certificate in the chain")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Cert, err))
			old := s.last[p]
			if old == nil {
				continue
			}
			c = *old
		}
		fresh[p] = &c
		certs = append(certs, &c)
		paths = append(paths, p.Cert)
	}
	if strict && len(errs) > 0 {
		return errors.Join(errs...)
	}
	if len(certs) == 0 {
		err := errors.New("no certificate to serve (tls.cert, tls.certificates, tls.dir)")
		if strict {
			return err
		}
		s.warnOnce(stamp, "certificates not reloaded", "err", err)
		return err
	}
	if len(errs) > 0 {
		s.warnOnce(stamp, "certificate not reloaded, the previous one stays", "err", errors.Join(errs...))
	} else {
		s.stamp, s.failed = stamp, ""
	}
	prev := s.current.Load()
	st := build(certs, paths, s.log)
	s.current.Store(st)
	s.last = fresh
	if prev != nil && s.log != nil && !slices.Equal(prev.certs, st.certs) {
		s.log.Info("certificates reloaded", "count", len(st.certs))
	}
	return nil
}

func (s *Store) warnOnce(state, msg string, args ...any) {
	if state == s.failed || s.log == nil {
		return
	}
	s.failed = state
	s.log.Warn(msg, args...)
}

// build indexes certs by the names they cover. The first is the fallback
// for clients that ask for no name or one none covers.
func build(certs []*tls.Certificate, paths []string, log *slog.Logger) *set {
	st := &set{names: map[string][]*tls.Certificate{}, fallback: certs[0]}
	for i, c := range certs {
		leaf := c.Leaf
		if leaf == nil { // not parsed: the fallback, by no name
			st.certs = append(st.certs, Cert{Path: paths[i]})
			continue
		}
		// SNI carries no addresses: a client that connects by address gets
		// the fallback.
		var names []string
		for _, n := range leaf.DNSNames {
			names = append(names, strings.ToLower(n))
		}
		name := leaf.Subject.CommonName
		if len(names) > 0 {
			name = names[0]
		}
		for _, n := range names {
			st.names[n] = append(st.names[n], c)
		}
		st.certs = append(st.certs, Cert{Name: name, Path: paths[i], NotAfter: leaf.NotAfter})
		if log != nil && time.Until(leaf.NotAfter) < 0 {
			log.Warn("certificate expired", "name", name, "path", paths[i], "not_after", leaf.NotAfter)
		}
	}
	for _, cs := range st.names {
		slices.SortStableFunc(cs, func(a, b *tls.Certificate) int { return b.Leaf.NotAfter.Compare(a.Leaf.NotAfter) })
	}
	return st
}
