package api

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// SigmaSync is the state of sigma.sync (in GET /v1/status) and the result
// of POST /v1/sigma/sync.
type SigmaSync struct {
	Version string    `json:"version,omitempty"` // the current rule set; "" before the first sync
	Rules   int       `json:"rules"`             // rules of it that load
	Checked time.Time `json:"checked,omitzero"`  // last check, by any worker
	Next    time.Time `json:"next,omitzero"`     // next automatic check
	Error   string    `json:"error,omitempty"`   // of the last check

	// Set by a sync.
	Changed bool     `json:"changed,omitempty"`
	New     []string `json:"new,omitempty"`      // ids of rules that were not loaded before
	Updated []string `json:"updated,omitempty"`  // ids of rules whose file changed
	Removed []string `json:"removed,omitempty"`  // ids no longer in SigmaHQ
	Refused []string `json:"refused,omitempty"`  // downloaded with the id of a local rule, left out
	NewMode string   `json:"new_mode,omitempty"` // "shadow": new and updated rules start in shadow mode
}

// SigmaSyncer keeps the SigmaHQ rules current (sigma.sync).
type SigmaSyncer interface {
	// Status returns nil when sigma.sync.dir is not set.
	Status() *SigmaSync
	// Sync checks for new rules now.
	Sync(ctx context.Context) (*SigmaSync, error)
}

func (a *API) syncSigma(w http.ResponseWriter, r *http.Request) {
	if a.SigmaSync == nil || a.SigmaSync.Status() == nil {
		writeErr(w, http.StatusConflict, "set sigma.sync.dir to a writable directory (in Docker: inside /data)")
		return
	}
	res, err := a.SigmaSync.Sync(r.Context())
	if err != nil {
		note(r, "err", err.Error())
		writeErr(w, http.StatusBadGateway, "sync failed, the current rules stay: "+err.Error())
		return
	}
	// What changed, for the audit log: the counts, and the ids of a few.
	note(r, "version", res.Version, "changed", res.Changed, "new", len(res.New), "updated", len(res.Updated),
		"removed", len(res.Removed), "refused", len(res.Refused), "new_mode", res.NewMode, "ids", firstOf(20, res.New, res.Updated, res.Removed))
	writeJSON(w, http.StatusOK, res)
}

// firstOf names up to n of the rules in lists: those a sync added, changed
// or removed.
func firstOf(n int, lists ...[]string) string {
	var ids []string
	for _, l := range lists {
		for _, id := range l {
			if len(ids) == n {
				return strings.Join(ids, ",") + ",…"
			}
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ",")
}
