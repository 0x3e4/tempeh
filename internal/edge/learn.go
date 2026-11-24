package edge

import (
	"strconv"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/learn"
	"github.com/0x3e4/tempeh/internal/stats"
)

// SetAnomalySignal turns anomalies.signal on or off: whether rules read
// what was learned of the host's traffic as anomaly.*.
func (s *Server) SetAnomalySignal(on bool) { s.signal.Store(on) }

// anomalySignal fills req.Anomaly from what was learned of its host.
func (s *Server) anomalySignal(req *engine.Request) {
	network := ""
	if req.Client.ASN != 0 {
		network = "AS" + strconv.FormatUint(uint64(req.Client.ASN), 10)
	}
	var values [len(learn.Dims)]string
	for i, d := range learn.Dims {
		switch d {
		case learn.Country:
			values[i] = req.Client.Country
		case learn.Network:
			values[i] = network
		case learn.JA4:
			values[i] = req.TLS.JA4
		case learn.UAFamily:
			values[i] = req.Client.UAFamily
		}
	}
	a := &req.Anomaly
	a.Host, a.Route, a.Metrics, a.New = s.Learn.Signal(stats.Host(req.Host), req.Route, values)
}
