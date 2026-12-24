package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/state"
)

// Blocklist is the response of GET /v1/blocklist: everything that should be
// dropped in the kernel. Version changes whenever the list does.
type Blocklist struct {
	Version uint64             `json:"version"`
	Entries []state.BlockEntry `json:"entries"`
}

func (a *API) blocklist() (Blocklist, <-chan struct{}) {
	v, entries, changed := a.Edge.Blocklist.Snapshot()
	if a.Config().Kernel.IncludeBans {
		for _, ban := range a.Edge.Bans.List() {
			if p, ok := ban.Prefix(); ok && !onion.Within(p) { // a circuit's packets are tor's
				entries = append(entries, state.BlockEntry{Prefix: p, Expires: ban.Expires,
					Reason: ban.Reason, Source: "ban:" + ban.ID})
			}
		}
	}
	return Blocklist{Version: v, Entries: entries}, changed
}

// getBlocklist supports long polling: with ?since=<version>&wait=30s the
// request is held until the list changes or the wait ends, so an enforcer
// applies new entries within moments without hammering the API.
func (a *API) getBlocklist(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Blocklist == nil {
		writeErr(w, http.StatusNotFound, "kernel blocklist disabled")
		return
	}
	if !a.Edge.Blocklist.Ready() {
		// Just started, the shared list not read yet: an enforcer that
		// took this worker's own escalations for the cluster's would lift
		// the others'. It keeps the last list it had meanwhile.
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusServiceUnavailable, "the shared blocklist was not read yet (cluster.redis)")
		return
	}
	q := r.URL.Query()
	since, _ := strconv.ParseUint(q.Get("since"), 10, 64)
	wait, err := parseDuration(q.Get("wait"), 0)
	if err != nil || wait < 0 {
		writeErr(w, http.StatusBadRequest, "invalid wait")
		return
	}
	wait = min(wait, 60*time.Second)

	bl, changed := a.blocklist()
	if since == 0 || bl.Version != since || wait == 0 {
		writeJSON(w, http.StatusOK, bl)
		return
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-changed:
	case <-t.C:
	case <-r.Context().Done():
		return
	}
	bl, _ = a.blocklist()
	writeJSON(w, http.StatusOK, bl)
}

func (a *API) removeBlock(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Blocklist == nil {
		writeErr(w, http.StatusNotFound, "kernel blocklist disabled")
		return
	}
	p, err := netip.ParsePrefix(r.URL.Query().Get("prefix"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "prefix: "+err.Error())
		return
	}
	p = p.Masked()
	note(r, "prefix", a.shown(p.String()))
	one := p == state.KernelPrefix(p.Addr()) // one client, no wider range
	if !a.Edge.Blocklist.Remove(p) && !(one && a.offenderBanned(p.Addr())) {
		writeErr(w, http.StatusNotFound, "not on the escalation list (bans are removed with DELETE /v1/bans/{id})")
		return
	}
	// Unblocking means "this client is fine": its reputation and the bans
	// tempeh made for it go too, or it would stay refused, and its next
	// request would be judged by the old penalty and escalated again.
	if one {
		a.startsOver(w, r, p.Addr())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
