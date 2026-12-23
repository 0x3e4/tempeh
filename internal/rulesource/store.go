package rulesource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/policy"
)

const stateSuffix = ".rules.json"

// StateFile is where dir keeps what the source name brought.
func StateFile(dir, name string) string { return filepath.Join(dir, name+stateSuffix) }

// StateName is the source whose state a file of that name holds.
func StateName(file string) (string, bool) {
	name, ok := strings.CutSuffix(filepath.Base(file), stateSuffix)
	return name, ok && sourceName.MatchString(name)
}

// ReadState is what the source name brought; nil when nothing yet.
func ReadState(dir, name string) (*State, error) {
	data, err := os.ReadFile(StateFile(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return DecodeState(data)
}

// DecodeState reads a state as Encode wrote it.
func DecodeState(data []byte) (*State, error) {
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("what the source brought does not read: %w", err)
	}
	return &st, nil
}

// Encode is the state as it is kept.
func (st *State) Encode() ([]byte, error) { return json.MarshalIndent(st, "", " ") }

// Load compiles what the source brought: the rules in force, and beside
// them the new versions that wait, in shadow (NextID). taken reports an id
// a file on this machine has: that one wins.
func (st *State) Load(src Source, file string, taken func(id string) bool) ([]engine.Rule, []error) {
	if st.Identity != src.identity() {
		return nil, nil // another key signs now: nothing of the old one's
	}
	var out []engine.Rule
	var errs []error
	add := func(text, id string, mode engine.Mode) {
		spec, err := Spec(text)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %s: %w", file, id, err))
			return
		}
		spec.ID = id
		if mode != "" {
			spec.Mode = string(mode)
		}
		r, err := policy.Compile(spec, file)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
			return
		}
		r.Meta().Origin = src.Name
		out = append(out, r)
	}
	for _, r := range st.Rules {
		if id := src.ID(r.ID); src.Wants(r.Pack) && !taken(id) {
			add(r.YAML, id, r.Base)
		}
	}
	for _, c := range st.Changes {
		if id := src.ID(c.ID); c.Kind == Changed && src.Wants(c.Pack) && !taken(id) {
			add(c.YAML, NextID(id), engine.ModeShadow)
		}
	}
	return out, errs
}

// Text is the entry of the rule that runs under id, "" for none.
func (st *State) Text(src Source, id string) string {
	for _, r := range st.Rules {
		if src.ID(r.ID) == id {
			return r.YAML
		}
	}
	for _, c := range st.Changes {
		if c.Kind == Changed && NextID(src.ID(c.ID)) == id {
			return c.YAML
		}
	}
	return ""
}

// PackInfo is a pack of a release, for people.
type PackInfo struct {
	Name  string `json:"name"`
	Rules int    `json:"rules"`
	Taken bool   `json:"taken"`
	About string `json:"about,omitempty"` // the publisher's words
}

// PackInfos are the packs of the release the state is from.
func (st *State) PackInfos(src Source) []PackInfo {
	out := []PackInfo{}
	rel := st.release()
	if rel == nil {
		return out
	}
	for _, p := range rel.Packs {
		list, _ := entries(p)
		out = append(out, PackInfo{Name: p.Name, Rules: len(list), Taken: src.Wants(p.Name), About: p.About()})
	}
	return out
}

// PlannedFor reports whether the state is what src's settings bring.
func (st *State) PlannedFor(src Source) bool { return st != nil && st.Settings == src.settings() }

// Reopen reads the release the state is from, to plan it again.
func (st *State) Reopen(src Source) (*Release, string, bool) {
	if st == nil || st.Identity != src.identity() {
		return nil, "", false
	}
	rel := st.release()
	return rel, st.Release, rel != nil
}

// Client fetches releases: https only, no redirect, and no further than a
// route set on the dashboard may reach (netguard).
func Client() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.Control}
	t.DialContext = d.DialContext
	return &http.Client{Timeout: 2 * time.Minute, Transport: t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ErrNotModified: the source has nothing since etag.
var ErrNotModified = errors.New("not modified")

// Fetch gets src's release and checks who signed it.
func Fetch(ctx context.Context, c *http.Client, src Source, etag string) (rel *Release, text, newTag string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.fileURL(), nil)
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tempeh")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if src.Token != "" {
		req.Header.Set("Authorization", "Bearer "+src.Token)
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, "", "", fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && etag != "":
		return nil, "", etag, ErrNotModified
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, "", "", fmt.Errorf("download: HTTP %d, a redirect: name the address it leads to", resp.StatusCode)
	case resp.StatusCode == http.StatusUnauthorized && src.Token != "":
		return nil, "", "", errors.New("the source does not know this token (HTTP 401): it was taken back, or belongs to another; ask for a new connection code")
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, "", "", errors.New("the source is private (HTTP 401): subscribe with the connection code it gives")
	case resp.StatusCode != http.StatusOK:
		return nil, "", "", fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxFile+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("download: %w", err)
	}
	if len(data) > MaxFile {
		return nil, "", "", fmt.Errorf("download: larger than %d MB", MaxFile>>20)
	}
	rel, text, err = Open(data, src.keys)
	return rel, text, resp.Header.Get("ETag"), err
}
