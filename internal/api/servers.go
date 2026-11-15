package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/state"
)

// ServerRequest is the body of POST /v1/servers: what an upstream address
// is to be put in.
type ServerRequest struct {
	Address string `json:"address"` // http://app-a:8080
	State   string `json:"state"`   // drain, maintenance or ready
	Reason  string `json:"reason,omitempty"`
	TTL     string `json:"ttl,omitempty"` // ready again by itself after this; "" never
	// Force holds an address even when it is the last of an upstream
	// that takes new requests.
	Force bool `json:"force,omitempty"`
}

// maxServerHold bounds how long an address is held without anyone
// letting it go.
const maxServerHold = 7 * 24 * time.Hour

func (a *API) listServers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.Edge.Servers.List())
}

// setServer drains an upstream address, puts it in maintenance, or lets it
// take requests again, on every worker and in every upstream that has it.
func (a *API) setServer(w http.ResponseWriter, r *http.Request) {
	var req ServerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	addr, err := state.ServerAddress(req.Address)
	note(r, "address", addr, "state", req.State, "reason", req.Reason, "ttl", req.TTL, "force", req.Force)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.Edge.ServerKnown(addr) {
		writeErr(w, http.StatusNotFound, addr+" is no address of an upstream in effect (as tempeh.yaml names it, scheme and port included)")
		return
	}
	switch req.State {
	case "ready":
		was, err := a.Edge.Servers.Ready(addr)
		switch {
		case err != nil:
			failed(w, err)
		case !was:
			writeErr(w, http.StatusNotFound, addr+" takes requests already")
		default:
			w.WriteHeader(http.StatusNoContent)
		}
		return
	case state.ServerDrain, state.ServerMaintenance:
	default:
		writeErr(w, http.StatusBadRequest, "state must be drain, maintenance or ready")
		return
	}
	if len(req.Reason) > 200 || strings.ContainsFunc(req.Reason, unicode.IsControl) {
		writeErr(w, http.StatusBadRequest, "reason: at most 200 characters, no control characters")
		return
	}
	now := time.Now().UTC()
	e := state.ServerState{Address: addr, State: req.State, Reason: req.Reason, By: a.actor(r), Since: now}
	if req.TTL != "" {
		ttl, err := time.ParseDuration(req.TTL)
		if err != nil || ttl < time.Minute || ttl > maxServerHold {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("ttl must be between 1m and %s", maxServerHold))
			return
		}
		e.Until = now.Add(ttl)
	}
	if empty := a.Edge.WouldEmpty(addr); len(empty) > 0 && !req.Force {
		writeErr(w, http.StatusConflict, addr+" is the last address that takes new requests of "+strings.Join(empty, ", ")+
			": with it held, "+map[string]string{state.ServerDrain: "requests go to it anyway, as the last resort",
			state.ServerMaintenance: "they get 503"}[req.State]+". Send force to hold it anyway")
		return
	}
	if err := a.Edge.Servers.Set(e); err != nil {
		failed(w, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}
