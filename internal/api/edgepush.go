package api

import (
	"errors"
	"net/http"

	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/state"
)

// The bans handed on to a CDN (edge_push): which its list is to hold,
// which are held back and why, and how the list is.

func (a *API) getEdgePush(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.EdgePush.Report(true))
}

// syncEdgePush looks at the list now. What is wrong with it is in the
// answer (look.error), not a failure of the request.
func (a *API) syncEdgePush(w http.ResponseWriter, r *http.Request) {
	err := a.EdgePush.Look(r.Context(), true)
	switch {
	case errors.Is(err, edgepush.ErrOff):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, edgepush.ErrBusy):
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	case err != nil:
		failed(w, err)
		return
	}
	rep := a.EdgePush.Report(true)
	if rep.Look != nil {
		note(r, "list", rep.Look.List, "entries", rep.Look.Entries)
		if rep.Look.Error != "" {
			note(r, "err", rep.Look.Error)
		}
	}
	writeJSON(w, http.StatusOK, rep)
}

// noteSignedIn writes down where someone with a role uses the dashboard
// from, while bans are handed on to a CDN: a ban of that address is not
// (state.SignedIn). In the background: the page does not wait for the disk
// or Redis.
func (a *API) noteSignedIn(r *http.Request) {
	if a.SignedIn == nil || !a.Config().EdgePush.On() {
		return
	}
	p, due := a.SignedIn.Due(a.mcpAddr(r))
	if !due {
		return
	}
	go func() {
		if err := a.SignedIn.Keep(p); err != nil && !errors.Is(err, state.ErrNotShared) {
			a.Log.Warn("edge_push: an address the dashboard is used from is not kept, so a ban of it may be handed on", "err", err)
		}
	}()
}
