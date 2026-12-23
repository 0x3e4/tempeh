package rulesource

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Rule is a rule as a source published it.
type Rule struct {
	ID   string `json:"id"` // as published, without the source's name
	Pack string `json:"pack"`
	YAML string `json:"yaml"` // its entry in the pack, comments kept
	// Base is the mode it runs in unless one is set for it: shadow for one
	// nobody has let decide yet; "" for the one it was published with.
	Base engine.Mode `json:"base,omitempty"`
}

// What a source did to a rule in force.
const (
	Changed = "changed"
	Removed = "removed"
)

// Change is what a source would do to a rule that is enforced: it waits
// until someone takes it or keeps the rule as it is.
type Change struct {
	ID   string `json:"id"`
	Pack string `json:"pack"`
	Kind string `json:"kind"`
	// YAML is the new version, which runs in shadow beside the old one.
	YAML string `json:"yaml,omitempty"`
	// Hash names what was decided on: another change since is another hash.
	Hash string `json:"hash"`
}

// Refused is a rule that was not taken, and why; with Pack instead of ID,
// a pack that cannot be read at all.
type Refused struct {
	ID   string `json:"id,omitempty"`
	Pack string `json:"pack,omitempty"`
	Why  string `json:"why"`
}

// State is what a source has brought: the rules in force, and the changes
// to them that wait.
type State struct {
	Identity string    `json:"identity"` // Source.identity
	Settings string    `json:"settings"` // Source.settings, of the last plan
	Sequence int64     `json:"sequence"`
	Created  time.Time `json:"created"`
	Release  string    `json:"release"` // the release's text, its signature checked
	// Packs are those the plan covers: only for these does it stand in for
	// the files on this machine.
	Packs   []string `json:"packs"`
	Rules   []Rule   `json:"rules"`
	Changes []Change `json:"changes,omitempty"`
	// Kept are the changes someone said no to, by rule: their hashes.
	Kept    map[string]string `json:"kept,omitempty"`
	Refused []Refused         `json:"refused,omitempty"`
	// Sent are the rules of this machine sent to the source, a hub, by id.
	Sent map[string]Sent `json:"sent,omitempty"`

	rel *Release
}

// OwnPacks are tempeh's own packs a source of them brought, which run here
// in place of the image's.
func (st *State) OwnPacks(src Source) []Pack {
	rel := st.release()
	if !src.stands || rel == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(rel.Packs), func(p Pack) bool { return !slices.Contains(st.Packs, p.Name) })
}

// NextID is the id the new version of a rule runs under while it waits.
// No rule can be published or added with an @ in its id.
func NextID(id string) string { return id + nextSuffix }

const nextSuffix = "@next"

// BaseID is the id of the rule a waiting version is of, or id itself.
func BaseID(id string) string { return strings.TrimSuffix(id, nextSuffix) }

// IsNext reports whether id is a waiting version's.
func IsNext(id string) bool { return strings.HasSuffix(id, nextSuffix) }

// Running is what runs under an id now.
type Running struct {
	Mode engine.Mode
	// Local: it is a file's on this machine, not the source's.
	Local bool
}

// Diff is what a plan changed, by the ids the rules run under.
type Diff struct {
	New, Updated, Removed []string
	// Waiting are the changes that wait since this plan.
	Waiting []string
	Titles  map[string]string
}

// Any reports whether there is something to tell.
func (d *Diff) Any() bool {
	return len(d.New)+len(d.Updated)+len(d.Removed)+len(d.Waiting) > 0
}

// Accepts says why a release may not follow what prev has, nil when it may.
func Accepts(prev *State, src Source, rel *Release, text string) error {
	if src.Preset != "" && rel.Name != src.Name {
		return fmt.Errorf("the release is %s's, not %s's", rel.Name, src.Name)
	}
	if prev == nil || prev.Identity != src.identity() {
		return nil
	}
	switch {
	case rel.Sequence < prev.Sequence:
		return fmt.Errorf("release %d is older than %d, which is here already", rel.Sequence, prev.Sequence)
	case rel.Sequence == prev.Sequence && text != prev.Release:
		return fmt.Errorf("release %d is not the one that came under this number before", rel.Sequence)
	}
	return nil
}

// Plan says what is in force once src publishes rel (whose text is text).
// prev is what was before (nil: nothing), running what runs now by id, and
// local the rules of the files on this machine that the release stands in
// for (LocalCopies).
//
// A rule that is not enforced follows the release at once, in the mode it
// has. An enforced one stays as it is: what the source did to it waits.
func Plan(prev *State, src Source, rel *Release, text string, running map[string]Running, local map[string]Rule) (*State, *Diff) {
	st := &State{Identity: src.identity(), Settings: src.settings(), Sequence: rel.Sequence, Created: rel.Created,
		Release: text, Packs: []string{}, Rules: []Rule{}, rel: rel}
	d := &Diff{Titles: map[string]string{}}
	had, kept, waited := map[string]Rule{}, map[string]string{}, map[string]string{}
	if prev != nil && prev.Identity == st.Identity {
		for _, r := range prev.Rules {
			if src.Wants(r.Pack) {
				had[r.ID] = r
			}
		}
		for _, c := range prev.Changes {
			waited[c.ID] = c.Hash
		}
		kept = prev.Kept
		st.Sent = prev.Sent
	}
	// A file's rule that runs is what is in force, whatever came before.
	for id, r := range local {
		if run, ok := running[src.ID(id)]; ok && run.Local && src.Wants(r.Pack) {
			had[id] = r
		}
	}
	wait := func(c Change) {
		if kept[c.ID] == c.Hash {
			if st.Kept == nil {
				st.Kept = map[string]string{}
			}
			st.Kept[c.ID] = c.Hash
			return
		}
		st.Changes = append(st.Changes, c)
		if waited[c.ID] != c.Hash {
			d.Waiting = append(d.Waiting, src.ID(c.ID))
		}
	}

	list, refused := read(rel, src)
	st.Refused = refused
	there := map[string]bool{}
	for _, e := range list {
		id := src.ID(e.ID)
		there[e.ID] = true
		d.Titles[id] = title(e.spec)
		old, was := had[e.ID]
		mode := running[id].Mode
		switch {
		case src.Trust == TrustFull:
			if !was {
				d.New = append(d.New, id)
			} else if hashOf(old) != e.hash {
				d.Updated = append(d.Updated, id)
			}
			st.Rules = append(st.Rules, e.Rule)
		case !was:
			e.Base = engine.ModeShadow
			d.New = append(d.New, id)
			st.Rules = append(st.Rules, e.Rule)
		case hashOf(old) == e.hash:
			e.Base = old.Base
			st.Rules = append(st.Rules, e.Rule)
		case mode != engine.ModeEnforce:
			// Nothing depends on it yet: it stays in the mode it is in,
			// whatever mode the new version is published with.
			e.Base = engine.ModeShadow
			if mode == engine.ModeOff {
				e.Base = engine.ModeOff
			}
			d.Updated = append(d.Updated, id)
			st.Rules = append(st.Rules, e.Rule)
		default:
			st.Rules = append(st.Rules, old)
			wait(Change{ID: e.ID, Pack: e.Pack, Kind: Changed, YAML: e.YAML, Hash: e.hash})
		}
	}

	// What the release no longer has. A rule that is there, but not for
	// this version of tempeh, was not removed: it stays as it is.
	unread, unreadPack := map[string]bool{}, map[string]bool{}
	for _, r := range refused {
		unread[r.ID] = true
		unreadPack[r.Pack] = true
	}
	for id, old := range had {
		full := src.ID(id)
		switch {
		case there[id]:
		case unread[id] || unreadPack[old.Pack]:
			st.Rules = append(st.Rules, old)
		case src.Trust == TrustFull || running[full].Mode != engine.ModeEnforce:
			d.Removed = append(d.Removed, full)
		default:
			st.Rules = append(st.Rules, old)
			wait(Change{ID: id, Pack: old.Pack, Kind: Removed, Hash: Removed + ":" + hashOf(old)})
		}
	}

	for _, p := range rel.Packs {
		if src.Wants(p.Name) {
			st.Packs = append(st.Packs, p.Name)
		}
	}
	for _, r := range st.Rules { // of a pack the release dropped
		if !slices.Contains(st.Packs, r.Pack) {
			st.Packs = append(st.Packs, r.Pack)
		}
	}
	slices.Sort(st.Packs)
	slices.SortFunc(st.Rules, func(a, b Rule) int { return strings.Compare(a.Pack+"\x00"+a.ID, b.Pack+"\x00"+b.ID) })
	slices.SortFunc(st.Changes, func(a, b Change) int { return strings.Compare(a.Pack+"\x00"+a.ID, b.Pack+"\x00"+b.ID) })
	for _, l := range [][]string{d.New, d.Updated, d.Removed, d.Waiting} {
		slices.Sort(l)
	}
	return st, d
}

// Decide takes the change of rule id that waits, or keeps the rule as it
// is. hash is that of the change someone looked at: when another one came
// since, it is ErrChanged.
func (st *State) Decide(id, hash string, take bool) (*State, error) {
	i := slices.IndexFunc(st.Changes, func(c Change) bool { return c.ID == id })
	if i < 0 {
		return nil, ErrNoChange
	}
	c := st.Changes[i]
	if c.Hash != hash {
		return nil, ErrChanged
	}
	out := *st
	out.Changes = slices.Delete(slices.Clone(st.Changes), i, i+1)
	out.Rules = slices.Clone(st.Rules)
	out.Kept = maps.Clone(st.Kept)
	if !take {
		if out.Kept == nil {
			out.Kept = map[string]string{}
		}
		out.Kept[id] = hash
		return &out, nil
	}
	j := slices.IndexFunc(out.Rules, func(r Rule) bool { return r.ID == id })
	switch {
	case j < 0:
	case c.Kind == Removed:
		out.Rules = slices.Delete(out.Rules, j, j+1)
	default:
		out.Rules[j] = Rule{ID: id, Pack: c.Pack, YAML: c.YAML}
	}
	return &out, nil
}

// Why a decision was not taken.
var (
	ErrNoChange = errors.New("no change of this rule waits")
	ErrChanged  = errors.New("another change of this rule came since: look at it again")
)

func packOf(file string) string {
	return strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
}

// CopyOf reports whether a policy file on this machine is one the source
// published, unchanged, of a pack the state covers: the source's rules
// stand in for it. A file someone edited is not, and its rules win.
func (st *State) CopyOf(src Source, file string, data []byte) bool {
	pack := packOf(file)
	if !src.stands || st.Identity != src.identity() || !src.Wants(pack) || !slices.Contains(st.Packs, pack) {
		return false
	}
	rel := st.release()
	return rel != nil && slices.Contains(rel.Known, KnownAs(pack, data))
}

// LocalCopies are the rules of the files that rel stands in for, by id.
func LocalCopies(src Source, rel *Release, files []string) map[string]Rule {
	st := &State{Identity: src.identity(), rel: rel}
	for _, p := range rel.Packs {
		st.Packs = append(st.Packs, p.Name)
	}
	out := map[string]Rule{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || !st.CopyOf(src, f, data) {
			continue
		}
		list, err := entries(Pack{Name: packOf(f), YAML: unixLines(string(data))})
		if err != nil {
			continue
		}
		for _, e := range list {
			if e.hash != "" {
				out[e.ID] = e.Rule
			}
		}
	}
	return out
}

func (st *State) release() *Release {
	if st.rel == nil && st.Release != "" {
		st.rel, _ = ParseRelease(st.Release)
	}
	return st.rel
}
