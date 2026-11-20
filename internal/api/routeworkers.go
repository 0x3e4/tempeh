package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/0x3e4/tempeh/internal/config"
)

// Which workers run with the routes and backends this one does: after a
// save, the editor shows on how many a change is in force. Each worker's
// heartbeat names a hash of its own (cluster.redis); without Redis that is
// not known, and the editor says so.

// RoutingHash is a short hash of the routes, backends and upstream_allow a
// configuration runs with.
func RoutingHash(cfg *config.Config) string {
	b, _ := json.Marshal(struct {
		Routes   map[string]config.RouteList
		Backends map[string]config.Backend
		Allow    []string
	}{cfg.Routes, cfg.Backends, cfg.UpstreamAllow})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// RoutingWorker is one worker, and whether it runs with this one's routes.
type RoutingWorker struct {
	Name string `json:"name"`
	Self bool   `json:"self,omitempty"`
	Up   bool   `json:"up"`
	// Same: its routes are this worker's; nil when it does not say (no
	// cluster.redis, or a tempeh older than the heartbeat's field).
	Same *bool `json:"same,omitempty"`
}

func (a *API) routingWorkers(w http.ResponseWriter, _ *http.Request) {
	self := RoutingHash(a.Config())
	out := []RoutingWorker{}
	if a.Edge.Events != nil {
		for _, n := range a.Edge.Events.Nodes() {
			rw := RoutingWorker{Name: n.Name, Self: n.Self, Up: n.Up != nil && *n.Up}
			switch {
			case n.Self:
				same := true
				rw.Same = &same
			case n.Routing != "":
				same := n.Routing == self
				rw.Same = &same
			}
			out = append(out, rw)
		}
	}
	writeJSON(w, http.StatusOK, out)
}
