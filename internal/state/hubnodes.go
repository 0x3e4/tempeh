package state

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// HubNode is a tempeh that takes this one's rules (rule_hub). Only a hash
// of its token is kept: it is shown once, in the connection code.
type HubNode struct {
	ID    string    `json:"id"` // 8 hex digits, also in the token
	Name  string    `json:"name"`
	Hash  string    `json:"hash"` // SHA-256 of the token, hex
	By    string    `json:"by,omitempty"`
	Added time.Time `json:"added"`
}

// HubLook is when a node last asked, and the release it has since.
type HubLook struct {
	Seen    time.Time `json:"seen"`
	Release int64     `json:"release"`
}

const (
	maxHubNodes  = 500
	hubPrefix    = "tempehnode_"
	hubLookEvery = 5 * time.Minute // looks in between are not written
)

var (
	hubNodeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	hubNodeID   = regexp.MustCompile(`^[0-9a-f]{8}$`)
	hubNodeHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// HubNodes are the nodes, and apart from them when each last asked: a look
// written while its node is being removed must not bring the node back.
type HubNodes struct {
	r      *Records[HubNode]
	looks  *Records[HubLook]
	missed atomic.Int64 // when a token nobody has last refreshed (UnixNano)
}

// NewHubNodes loads the nodes from file, and their looks from looks, if
// they exist. Empty file names keep them in memory.
func NewHubNodes(file, looks string) (*HubNodes, error) {
	r, err := newRecords(file, maxHubNodes, func(id string, n HubNode) bool {
		return n.ID == id && ValidHubNode(n)
	}, nil)
	if err != nil {
		return nil, err
	}
	r.fresh = true
	l, err := newRecords[HubLook](looks, 2*maxHubNodes, nil, nil)
	if err != nil {
		return nil, err
	}
	return &HubNodes{r: r, looks: l}, nil
}

// Why a node is not added.
var (
	ErrHubNode     = errors.New("a node of that name is there already")
	ErrHubNodeName = errors.New("name the node with up to 63 letters, digits, '.', '_' or '-'")
)

// Add makes a node and its token.
func (h *HubNodes) Add(name, by string, now time.Time) (HubNode, string, error) {
	if !hubNodeName.MatchString(name) {
		return HubNode{}, "", ErrHubNodeName
	}
	b := make([]byte, 4+32)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b[:4])
	token := hubPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(b[4:])
	n := HubNode{ID: id, Name: name, Hash: TokenHash(token), By: by, Added: now.UTC()}
	values := map[string]HubNode{id: n}
	err := h.r.change(func(m map[string]HubNode) ([]string, []string, error) {
		for _, o := range m {
			if strings.EqualFold(o.Name, name) {
				return nil, nil, ErrHubNode
			}
		}
		if len(m) >= h.r.max {
			return nil, nil, fmt.Errorf("at most %d nodes", h.r.max)
		}
		m[id] = n
		return []string{id}, nil, nil
	}, values)
	return n, token, err
}

// Match is the node a token is of.
func (h *HubNodes) Match(token string, now time.Time) (HubNode, bool) {
	if !strings.HasPrefix(token, hubPrefix) || len(token) > 100 {
		return HubNode{}, false
	}
	id, _, _ := strings.Cut(token[len(hubPrefix):], "_")
	n, ok := h.r.Snapshot()[id]
	if !ok {
		// Made on another worker a moment ago, perhaps: looked up once a
		// second at most, however many come.
		last := h.missed.Load()
		if now.UnixNano()-last < int64(time.Second) || !h.missed.CompareAndSwap(last, now.UnixNano()) || h.r.Reload() != nil {
			return HubNode{}, false
		}
		if n, ok = h.r.Snapshot()[id]; !ok {
			return HubNode{}, false
		}
	}
	if subtle.ConstantTimeCompare([]byte(TokenHash(token)), []byte(n.Hash)) != 1 {
		return HubNode{}, false
	}
	return n, true
}

// Looked notes that a node asked, and has release since. It reports
// whether that is another release than before.
func (h *HubNodes) Looked(id string, release int64, now time.Time) (news bool, err error) {
	l := h.looks.Snapshot()[id]
	news = l.Release != release
	if !news && now.Sub(l.Seen) < hubLookEvery {
		return false, nil
	}
	return news, h.looks.Put(map[string]HubLook{id: {Seen: now.UTC(), Release: release}}, false)
}

// List is the nodes by name, each with its last look.
func (h *HubNodes) List() ([]HubNode, map[string]HubLook) {
	out := make([]HubNode, 0)
	if h == nil {
		return out, nil
	}
	for _, n := range h.r.Snapshot() {
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b HubNode) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, h.looks.Snapshot()
}

// Remove takes a node's token back. It reports whether it was there.
func (h *HubNodes) Remove(id string) (bool, error) {
	ok, err := h.r.Remove(id)
	if err != nil {
		return ok, err
	}
	// Its look too, and any of a node removed as it was asking.
	nodes, gone := h.r.Snapshot(), []string{}
	for id := range h.looks.Snapshot() {
		if _, there := nodes[id]; !there {
			gone = append(gone, id)
		}
	}
	if len(gone) > 0 {
		_ = h.looks.Swap(gone, nil)
	}
	return ok, nil
}

// ValidHubNode reports whether n is one Add could have made.
func ValidHubNode(n HubNode) bool {
	return hubNodeID.MatchString(n.ID) && hubNodeHash.MatchString(n.Hash) && hubNodeName.MatchString(n.Name)
}

// AddMany keeps nodes, over those of the same id, all or none: a restore
// (docs "Backup and restore").
func (h *HubNodes) AddMany(ns []HubNode) error {
	m := make(map[string]HubNode, len(ns))
	for _, n := range ns {
		m[n.ID] = n
	}
	return h.r.Put(m, false)
}

// Fits says whether nodes with these ids could be added now (AddMany).
func (h *HubNodes) Fits(ids []string) error { return h.r.Fits(ids) }

// Refresh picks up what other workers changed.
func (h *HubNodes) Refresh() error { return errors.Join(h.r.Refresh(), h.looks.Refresh()) }

// Share moves the nodes to st and their looks to looks, for workers on
// different hosts.
func (h *HubNodes) Share(st, looks Store) error {
	if err := h.r.Share(st); err != nil {
		return err
	}
	return h.looks.Share(looks)
}

// Pend refuses changes until Share; see Records.Pend.
func (h *HubNodes) Pend() { h.r.Pend(); h.looks.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it.
func (h *HubNodes) Gen() uint64 {
	if h == nil {
		return 0
	}
	return h.r.Gen() + h.looks.Gen()
}
