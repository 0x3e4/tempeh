package api

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/share"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
)

// ShareRequest is the body of POST /v1/events/{id}/share; every field may
// be left out.
type ShareRequest struct {
	TTL    string `json:"ttl"`    // how long the link works: default 24h, at most share.max_ttl
	Views  *int   `json:"views"`  // how often it can be opened: default 1; 0 any number until it expires
	Detail string `json:"detail"` // summary (default) or technical
	Note   string `json:"note"`   // shown at the top of the report
}

// ShareLink answers it. The URL is only ever in this answer: tempeh keeps
// the hash of its token.
type ShareLink struct {
	URL string `json:"url"`
	state.ShareInfo
}

const (
	defaultShareTTL = 24 * time.Hour
	maxShareViews   = 100
)

// createShare makes a link to the report of one decision, for someone
// without the dashboard. The report is made now and kept as it is: the
// link shows no more than was shared, and works after the decision has
// left the event log.
func (a *API) createShare(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Shares == nil {
		writeErr(w, http.StatusNotFound, "share.enabled is off")
		return
	}
	id := r.PathValue("id")
	ev, ok := a.Edge.Events.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "event not in memory (it may be older than the ring buffer)")
		return
	}
	var req ShareRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cfg := a.Config()
	ttl := defaultShareTTL
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil || d <= 0 {
			writeErr(w, http.StatusBadRequest, "ttl must be a duration such as 1h or 24h")
			return
		}
		ttl = d
	}
	if ttl > cfg.Share.MaxTTL {
		writeErr(w, http.StatusBadRequest, "ttl may be at most "+cfg.Share.MaxTTL.String()+" (share.max_ttl)")
		return
	}
	views := 1
	if req.Views != nil {
		views = *req.Views
	}
	if views < 0 || views > maxShareViews {
		writeErr(w, http.StatusBadRequest, "views must be from 0 (any number until it expires) to 100")
		return
	}
	detail := req.Detail
	switch detail {
	case "":
		detail = share.Summary
	case share.Summary, share.Technical:
	default:
		writeErr(w, http.StatusBadRequest, "detail must be summary or technical")
		return
	}
	msg := cleanNote(req.Note)
	if utf8.RuneCountInString(msg) > share.MaxNote {
		writeErr(w, http.StatusBadRequest, "the note may have at most 2000 characters")
		return
	}
	// The link goes to the site the request went to. A name tempeh does not
	// serve is whoever registered it: a link there would hand them the token.
	host, ok := shareHost(ev.Request.Host)
	if !ok || ev.Decision.Reason == edge.ReasonMisdirected || !a.Edge.Serves(stats.Host(host)) {
		writeErr(w, http.StatusBadRequest, "the request went to no site served here, so there is no site for the link")
		return
	}
	by := a.actor(r)
	token, hash := share.Token()
	now := time.Now()
	e := state.ShareEntry{Event: ev.Request.ID, Host: host, Detail: detail, Views: views, By: by,
		Created: now, Expires: now.Add(ttl), Report: share.Build(&ev, detail, msg)}
	note(r, "event", e.Event, "share", hash[:state.ShareIDLen], "detail", detail, "views", views, "ttl", ttl.String())
	if err := a.Edge.Shares.Add(hash, e); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, ShareLink{
		URL: "https://" + host + edge.SharePath + token,
		ShareInfo: state.ShareInfo{ID: hash[:state.ShareIDLen], Event: e.Event, Host: host, Detail: detail,
			Views: views, By: by, Created: e.Created, Expires: e.Expires},
	})
}

// shareHost is the site of a link: the request's Host as a checked host
// name or address, with its port unless that is 443.
func shareHost(raw string) (string, bool) {
	h := stats.Host(raw)
	if h == "" {
		return "", false
	}
	if ip, err := netip.ParseAddr(h); err == nil && ip.Is6() {
		h = "[" + h + "]"
	}
	if _, port, err := net.SplitHostPort(raw); err == nil {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		if n != 443 {
			h += ":" + port
		}
	}
	return h, true
}

// cleanNote keeps a note's text and line breaks, nothing a terminal or a
// page would interpret.
func cleanNote(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), "")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= 0x20 && r != 0x7f && (r < 0x80 || r > 0x9f) {
			return r
		}
		return -1
	}, s))
}

func (a *API) listShares(w http.ResponseWriter, _ *http.Request) {
	if a.Edge.Shares == nil {
		writeJSON(w, http.StatusOK, []state.ShareInfo{})
		return
	}
	writeJSON(w, http.StatusOK, a.Edge.Shares.List())
}

// removeShare withdraws a link: it stops working at once, on every worker.
func (a *API) removeShare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "share", id)
	if a.Edge.Shares == nil {
		writeErr(w, http.StatusNotFound, "share.enabled is off")
		return
	}
	found, err := a.Edge.Shares.Remove(id)
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
	case !found:
		writeErr(w, http.StatusNotFound, "no shared link "+id)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
