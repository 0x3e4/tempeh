package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// CacheView is what GET /v1/cache says: the hosts the cache keeps, what
// this worker's holds, and the purges of the last hour.
type CacheView struct {
	Hosts        []string           `json:"hosts"`
	Rules        int                `json:"rules"`
	MaxMB        int                `json:"max_mb"`
	MaxObjectMB  int                `json:"max_object_mb"`
	StaleIfError string             `json:"stale_if_error"`
	Node         string             `json:"node,omitempty"`
	Store        cache.Stats        `json:"store"`
	Purges       []state.CachePurge `json:"purges"`
}

// cacheOff answers 404 and reports true when features.cache is off:
// nothing of the cache is read or purged then.
func (a *API) cacheOff(w http.ResponseWriter) bool {
	if a.Config().Features.CacheOn() {
		return false
	}
	writeErr(w, http.StatusNotFound, "the cache is off (features.cache in tempeh.yaml)")
	return true
}

// cacheOffered offers tempeh_purge_cache while the cache is on and keeps
// a host.
func cacheOffered(a *API) bool {
	cfg := a.Config()
	return cfg.Features.CacheOn() && len(cfg.Cache.Hosts) > 0
}

func (a *API) cacheView(w http.ResponseWriter, _ *http.Request) {
	if a.cacheOff(w) {
		return
	}
	cfg := a.Config()
	v := CacheView{Hosts: append([]string{}, cfg.Cache.Hosts...), Rules: len(cfg.Cache.Rules),
		MaxMB: cfg.Cache.MaxMB, MaxObjectMB: cfg.Cache.MaxObjectMB, Node: cfg.Cluster.Node, Purges: []state.CachePurge{}}
	if cfg.Cache.StaleIfError != nil {
		v.StaleIfError = cfg.Cache.StaleIfError.String()
	}
	if a.Edge != nil {
		v.Store = a.Edge.CacheStats()
		v.Purges = a.Edge.CachePurges.List()
	}
	writeJSON(w, http.StatusOK, v)
}

// PurgeRequest is the body of POST /v1/cache/purge.
type PurgeRequest struct {
	Host string `json:"host"`           // a host the cache keeps, or "*" every one
	Path string `json:"path,omitempty"` // a prefix of the path; "" all of the host
}

// purgeCache drops what every worker's cache keeps of a host, or of the
// paths under a prefix there: this worker at once, the others on their
// next sync.
func (a *API) purgeCache(w http.ResponseWriter, r *http.Request) {
	if a.cacheOff(w) {
		return
	}
	var req PurgeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	host := strings.TrimSpace(req.Host)
	switch {
	case host == "*":
	case strings.HasPrefix(host, "*."):
		n, ok := config.HostPattern(host)
		if !ok {
			writeErr(w, http.StatusBadRequest, "host: a name, *.domain or *")
			return
		}
		host = n
	default:
		host = stats.Host(host)
	}
	path := strings.TrimSpace(req.Path)
	if path != "" {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") {
			writeErr(w, http.StatusBadRequest, "path: a prefix of the path, starting with /, without a query: a purge takes every query of a path")
			return
		}
		// As the cache keeps the visitor's path (Key.Path); a trailing
		// slash stays: /assets/ is what is under /assets.
		if path = engine.NormalizePath(path); path == "/" {
			path = ""
		}
	}
	note(r, "host", host, "path", path)
	cfg := a.Config()
	if host == "" || len(cfg.Cache.Hosts) == 0 || !strings.HasPrefix(host, "*") && !cfg.CacheOn(host) {
		writeErr(w, http.StatusNotFound, "the cache keeps nothing of "+host+": cache.hosts names the hosts it keeps")
		return
	}
	if a.Edge == nil || a.Edge.CachePurges == nil {
		writeErr(w, http.StatusServiceUnavailable, "no cache here")
		return
	}
	p, err := a.Edge.CachePurges.Add(state.CachePurge{Host: host, Path: path, By: a.actor(r)})
	switch {
	case errors.Is(err, state.ErrPurge):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		failed(w, err)
		return
	}
	n := a.Edge.ApplyPurges()
	note(r, "purged", n)
	writeJSON(w, http.StatusOK, map[string]any{"purge": p, "here": n, "others": "on their next sync"})
}
