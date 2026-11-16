package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/state"
)

// roleNamed is the Role a name stands for, or RoleNone.
func roleNamed(s string) Role {
	switch s {
	case "viewer":
		return RoleViewer
	case "operator":
		return RoleOperator
	case "admin":
		return RoleAdmin
	}
	return RoleNone
}

// caller is who sent an admin API request: which token, with which role.
type caller struct {
	name string
	role Role
}

type callerKey struct{}

// callerOf matches a request's bearer token: the admin token is an admin,
// the read token a viewer, and a token made with a role has that role.
func (a *API) callerOf(r *http.Request) (caller, bool) {
	got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case got == "":
		return caller{}, false
	case tokenMatches(got, a.Token):
		return caller{"admin token", RoleAdmin}, true
	case tokenMatches(got, a.ReadToken):
		return caller{"read token", RoleViewer}, true
	}
	if e, ok := a.Tokens.Match(got, time.Now()); ok {
		return caller{"token " + e.Name + " (" + e.ID + ")", roleNamed(e.Role)}, true
	}
	return caller{}, false
}

// withRole lets a request through with a token whose role is need or
// above, and notes the token in the audit record.
func (a *API) withRole(need Role, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, ok := a.callerOf(r)
		switch {
		case !ok:
			a.refused(r, r.Header.Get("Authorization") != "")
			writeErr(w, http.StatusUnauthorized, "missing or invalid token")
			return
		case c.role < need:
			// A valid token asking for more than its role: no change, but
			// the audit log has it, as the dashboard's refusals.
			a.auditLog().Warn("admin api: refused", append([]any{logship.StreamKey, logship.StreamAudit, "action", r.Method + " " + r.URL.Path,
				"status", http.StatusForbidden, "token", c.name, "role", c.role.String(), "needs", need.String()}, a.remote(r)...)...)
			writeErr(w, http.StatusForbidden, fmt.Sprintf("this takes the %s role; the %s has %s", need, c.name, c.role))
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	}
}

// noted adds the token of an admin API request to its audit record.
func noted(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(callerKey{}).(caller); ok {
			note(r, "token", c.name, "role", c.role.String())
		}
		h(w, r)
	}
}

// TokenView is a token as listed: never its hash.
type TokenView struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Role    string    `json:"role"`
	By      string    `json:"by,omitempty"`
	Added   time.Time `json:"added"`
	Expires time.Time `json:"expires,omitzero"`
	Expired bool      `json:"expired,omitempty"`
}

func (a *API) listTokens(w http.ResponseWriter, r *http.Request) {
	if a.Tokens == nil {
		writeJSON(w, http.StatusOK, []TokenView{})
		return
	}
	now := time.Now()
	out := []TokenView{}
	for _, e := range a.Tokens.List() {
		out = append(out, TokenView{ID: e.ID, Name: e.Name, Role: e.Role, By: e.By, Added: e.Added, Expires: e.Expires, Expired: e.Expired(now)})
	}
	writeJSON(w, http.StatusOK, out)
}

// TokenCreated is a token just made: the only time it is shown.
type TokenCreated struct {
	TokenView
	Token string `json:"token"`
}

// createToken makes a token with a role. The answer is the only place the
// token is ever shown.
func (a *API) createToken(w http.ResponseWriter, r *http.Request) {
	if a.Tokens == nil {
		writeErr(w, http.StatusServiceUnavailable, "tokens are not available")
		return
	}
	var req struct {
		Name string `json:"name"`
		Role string `json:"role"`
		TTL  string `json:"ttl"` // "90d", "720h"; "" never expires
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "body: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 || strings.ContainsFunc(req.Name, unicode.IsControl) {
		writeErr(w, http.StatusBadRequest, "name: what the token is for, 1 to 64 characters")
		return
	}
	if roleNamed(req.Role) == RoleNone {
		writeErr(w, http.StatusBadRequest, "role: viewer, operator or admin")
		return
	}
	ttl, err := parseDuration(req.TTL, 0)
	if err != nil || ttl < 0 || ttl > 5*365*24*time.Hour {
		writeErr(w, http.StatusBadRequest, "ttl: a duration up to 5 years (90d, 720h), or empty for none")
		return
	}
	token, id, hash := state.NewToken()
	now := time.Now().UTC()
	e := state.TokenEntry{ID: id, Name: req.Name, Role: req.Role, Hash: hash, By: a.actor(r), Added: now}
	if ttl > 0 {
		e.Expires = now.Add(ttl)
	}
	note(r, "id", id, "name", req.Name, "token_role", req.Role, "ttl", req.TTL)
	if err := a.Tokens.Add(e); err != nil {
		failed(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, TokenCreated{TokenView: TokenView{ID: id, Name: e.Name, Role: e.Role, By: e.By, Added: e.Added, Expires: e.Expires}, Token: token})
}

func (a *API) removeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "id", id)
	if a.Tokens == nil {
		writeErr(w, http.StatusNotFound, "no such token")
		return
	}
	ok, err := a.Tokens.Remove(id)
	switch {
	case err != nil:
		failed(w, err)
	case !ok:
		writeErr(w, http.StatusNotFound, "no such token")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
