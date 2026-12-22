package edge

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// RuleHub shares this machine's rules with its nodes (rule_hub).
type RuleHub interface {
	// Serves reports whether the hub is on and answers under host.
	Serves(host string) bool
	// Release is what is published now; nil until something is.
	Release() *HubRelease
	Nodes() *state.HubNodes
}

// HubRelease is a published file.
type HubRelease struct {
	Data   []byte
	Tag    string // its ETag
	Number int64
}

const (
	maxHubLooks   = 60 // a node, a minute
	maxHubUnknown = 30 // a client without a token of ours, a minute
)

// forRuleHub reports whether a request for the hub's path is the hub's: on
// its host, or with a node's token wherever. A hub turned off, or moved to
// another host, still gets those: they are not passed on to a site.
func (s *Server) forRuleHub(r *http.Request) bool {
	if s.RuleHub.Serves(stats.Host(r.Host)) {
		return true
	}
	_, ok := s.hubNode(r)
	return ok
}

// hubNode is the node whose token the request has.
func (s *Server) hubNode(r *http.Request) (state.HubNode, bool) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return state.HubNode{}, false
	}
	return s.RuleHub.Nodes().Match(strings.TrimSpace(token), time.Now())
}

// serveRuleHub answers a node that asks for the rules, before anything
// about the request is judged: a node is known by its token, not by how it
// looks. Nobody else learns more than that something is here. A wrong token
// is no attack by itself (a node whose token was taken back goes on asking)
// and is held against nobody; it is only counted.
func (s *Server) serveRuleHub(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer := peerAddr(r.RemoteAddr)
	v := s.via(r, peer)
	s.dropProof(r)
	req := s.buildRequest(r, peer, v)
	if req.Scheme != "https" {
		http.Error(w, "only over https", http.StatusForbidden)
		return
	}
	client, _ := netip.ParseAddr(req.ClientIP)
	if !s.inflight.acquire(client) {
		http.Error(w, "too many requests at once", http.StatusTooManyRequests)
		return
	}
	defer s.inflight.release(client)

	// A node has a count of its own: someone else behind its address does
	// not use it up.
	node, known := s.hubNode(r)
	who, most := "client "+clientKey(req.ClientIP), uint64(maxHubUnknown)
	if known {
		who, most = "node "+node.ID, maxHubLooks
	}
	if uint64(s.hubRates.Add(who)) > most {
		h.Set("Retry-After", "60")
		http.Error(w, "too many requests: try again in a minute", http.StatusTooManyRequests)
		return
	}
	if !known {
		h.Set("WWW-Authenticate", `Bearer realm="tempeh rules"`)
		http.Error(w, "a node's token is needed", http.StatusUnauthorized)
		return
	}
	if !s.RuleHub.Serves(stats.Host(r.Host)) {
		http.Error(w, "no rules are shared here", http.StatusNotFound)
		return
	}
	rel := s.RuleHub.Release()
	if rel == nil {
		http.Error(w, "nothing is published yet", http.StatusNotFound)
		return
	}
	news, err := s.RuleHub.Nodes().Looked(node.ID, rel.Number, time.Now())
	if err != nil {
		s.log.Warn("a node's look at the rules not kept", "node", node.Name, "err", err)
	} else if news {
		s.log.Info("a node has the rules", "node", node.Name, "release", rel.Number)
	}
	h.Set("ETag", rel.Tag)
	if sameTag(r.Header.Get("If-None-Match"), rel.Tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(rel.Data)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(rel.Data)
	}
}

// sameTag reports whether an If-None-Match header names tag. A proxy that
// compressed the answer made the tag a weak one.
func sameTag(header, tag string) bool {
	for _, t := range strings.Split(header, ",") {
		if t = strings.TrimSpace(t); t == "*" || strings.TrimPrefix(t, "W/") == tag {
			return true
		}
	}
	return false
}
