package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/audit"
)

// maxAuditReads bounds the audit reads running at once: each one may read
// every worker's audit file.
const maxAuditReads = 2

// adminOnly keeps a read to the dashboard's admins, whether or not the
// dashboard may change things: who did what is theirs to see.
func (a *API) adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if whoFrom(r).role < RoleAdmin {
			writeErr(w, http.StatusForbidden, "this takes the admin role")
			return
		}
		h(w, r)
	}
}

// listAudit answers GET /v1/audit and the dashboard's /api/audit with the
// audit records, newest first: ?since= (a time, RFC 3339, or how far back:
// 24h), ?until= (a time), ?kind= (change, sign-in, refused, automatic,
// view), ?actor=, ?action= (the route, as the records name it), ?q= (a part
// of the record), ?offset= and ?limit= (50, up to 500).
func (a *API) listAudit(w http.ResponseWriter, r *http.Request) {
	if a.Audit == nil {
		writeErr(w, http.StatusNotFound, "no audit file: audit.path, or events.path to put it beside, is not set")
		return
	}
	q := r.URL.Query()
	var aq audit.Query
	var err error
	if aq.Since, err = since(q.Get("since"), time.Now()); err != nil {
		writeErr(w, http.StatusBadRequest, "since: "+err.Error())
		return
	}
	if s := q.Get("until"); s != "" {
		if aq.Until, err = time.Parse(time.RFC3339, s); err != nil {
			writeErr(w, http.StatusBadRequest, "until: a time such as 2026-11-16T12:00:00Z")
			return
		}
	}
	aq.Kind = q.Get("kind")
	if aq.Kind != "" && !slices.Contains([]string{audit.KindChange, audit.KindSignIn, audit.KindRefused, audit.KindAutomatic, audit.KindView}, aq.Kind) {
		writeErr(w, http.StatusBadRequest, "kind: change, sign-in, refused, automatic or view")
		return
	}
	aq.Actor, aq.Action, aq.Text = q.Get("actor"), q.Get("action"), q.Get("q")
	if len(aq.Actor) > 256 || len(aq.Action) > 256 || len(aq.Text) > 256 {
		writeErr(w, http.StatusBadRequest, "actor, action and q: 256 characters at most")
		return
	}
	aq.Offset, _ = strconv.Atoi(q.Get("offset"))
	aq.Limit, _ = strconv.Atoi(q.Get("limit"))
	if aq.Offset > audit.MaxOffset {
		writeErr(w, http.StatusBadRequest, "offset: "+strconv.Itoa(audit.MaxOffset)+" at most; narrow the window instead")
		return
	}
	if a.auditing.Add(1) > maxAuditReads {
		a.auditing.Add(-1)
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, "audit reads already running; try again")
		return
	}
	defer a.auditing.Add(-1)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, a.Audit.Read(ctx, aq))
}

// since reads ?since=: a time, or how far back from now (24h, 7d).
func since(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if n, ok := cutDays(s); ok {
		return now.AddDate(0, 0, -n), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return time.Time{}, errSince
	}
	return now.Add(-d), nil
}

var errSince = errors.New("a time such as 2026-11-16T12:00:00Z, or how far back: 1h, 24h, 7d")

// cutDays reads 7d, 30d, 90d.
func cutDays(s string) (int, bool) {
	if len(s) < 2 || s[len(s)-1] != 'd' {
		return 0, false
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	return n, err == nil && n > 0 && n <= 3660
}
