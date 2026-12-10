package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
)

// NetworkReport is GET /v1/network: what network says for every host and
// each host of its own (docs "Network"), and what tempeh does without a
// setting of network's, from where it is set.
type NetworkReport struct {
	GRPC           bool          `json:"grpc"`
	CountryHeader  string        `json:"country_header"` // "" for none
	TrueClientIP   bool          `json:"true_client_ip"`
	PseudoIPv4     string        `json:"pseudo_ipv4"`     // off, add, overwrite
	MethodOverride string        `json:"method_override"` // drop, keep
	Hosts          []NetworkHost `json:"hosts"`

	// Listen: listen.https and listen.http as set; DualStack when one
	// names a port only, so tempeh takes IPv4 and IPv6 alike.
	Listen    []string `json:"listen"`
	DualStack bool     `json:"dual_stack"`
	HTTP3     bool     `json:"http3"`
	// MaxSize is limits.body.max_size in bytes: 0 for no bound.
	MaxSize int64 `json:"max_size"`
	NEL     bool  `json:"nel"`
	// Onion: listen.onion, or onion_location names an onion service.
	Onion bool `json:"onion"`
	// CountryFrom is where client.country comes from: header (a trusted
	// proxy's geoip.header), database, both, or "" (none: every client's
	// is XX to the upstream).
	CountryFrom string `json:"country_from"`
}

// NetworkHost is an entry of network.hosts: what it leaves out (null)
// takes every host's.
type NetworkHost struct {
	Host string `json:"host"`
	config.NetworkOptions
}

// NetworkHostDoc is a network.hosts entry as tempeh.yaml writes it.
type NetworkHostDoc struct {
	GRPC           *bool   `yaml:"grpc,omitempty" json:"grpc,omitempty"`
	CountryHeader  *string `yaml:"country_header,omitempty" json:"country_header,omitempty"`
	TrueClientIP   *bool   `yaml:"true_client_ip,omitempty" json:"true_client_ip,omitempty"`
	PseudoIPv4     *string `yaml:"pseudo_ipv4,omitempty" json:"pseudo_ipv4,omitempty"`
	MethodOverride *string `yaml:"method_override,omitempty" json:"method_override,omitempty"`
}

func (d NetworkHostDoc) empty() bool {
	return d.GRPC == nil && d.CountryHeader == nil && d.TrueClientIP == nil && d.PseudoIPv4 == nil && d.MethodOverride == nil
}

// NetworkSettings is the body of PUT /v1/network: without Host (or
// "all"), for every host; with one, a name or *.domain, its own entry. A
// key left out stays as it is; inherit, for a host, takes every host's.
type NetworkSettings struct {
	Host string `json:"host,omitempty"`
	// GRPC and TrueClientIP: on or off; for a host also inherit.
	GRPC         string `json:"grpc,omitempty"`
	TrueClientIP string `json:"true_client_ip,omitempty"`
	// CountryHeader: a header's name, "" for none; for a host also inherit.
	CountryHeader *string `json:"country_header,omitempty"`
	// PseudoIPv4: off, add or overwrite; for a host also inherit.
	PseudoIPv4 string `json:"pseudo_ipv4,omitempty"`
	// MethodOverride: drop or keep; for a host also inherit.
	MethodOverride string `json:"method_override,omitempty"`
}

const networkInherit = "inherit"

// networkHosts are network.hosts, normalized and sorted, the country
// header's name as it is sent.
func networkHosts(cfg *config.Config) []NetworkHost {
	out := []NetworkHost{}
	for h, o := range cfg.Network.Hosts {
		n, ok := config.HostPattern(h)
		if !ok {
			continue
		}
		if o.CountryHeader != nil && *o.CountryHeader != "" {
			if c, err := config.CountryHeaderName(*o.CountryHeader); err == nil {
				o.CountryHeader = &c
			}
		}
		out = append(out, NetworkHost{Host: n, NetworkOptions: o})
	}
	slices.SortFunc(out, func(a, b NetworkHost) int { return strings.Compare(a.Host, b.Host) })
	return out
}

// networkReport answers GET /v1/network.
func (a *API) networkReport(w http.ResponseWriter, _ *http.Request) {
	cfg := a.Config()
	all := cfg.NetworkFor("") // no host's entry matches "": every host's
	rep := NetworkReport{GRPC: all.GRPC, CountryHeader: all.CountryHeader, TrueClientIP: all.TrueClientIP, PseudoIPv4: all.PseudoIPv4, MethodOverride: all.MethodOverride,
		Hosts: networkHosts(cfg), Listen: []string{}, HTTP3: cfg.Listen.HTTP3, MaxSize: int64(cfg.Limits.Body.MaxSize),
		NEL: cfg.NEL.Enabled, Onion: cfg.Listen.Onion != "" || len(cfg.OnionLocations()) > 0}
	for _, l := range []string{cfg.Listen.HTTPS, cfg.Listen.HTTP} {
		if l == "" {
			continue
		}
		rep.Listen = append(rep.Listen, l)
		if host, _, err := net.SplitHostPort(l); err == nil && (host == "" || host == "::") {
			rep.DualStack = true
		}
	}
	switch h, db := cfg.GeoIP.Header != "", cfg.GeoIP.Database != ""; {
	case h && db:
		rep.CountryFrom = "both"
	case h:
		rep.CountryFrom = "header"
	case db:
		rep.CountryFrom = "database"
	}
	writeJSON(w, http.StatusOK, rep)
}

// networkWritable answers the request and reports false when tempeh.yaml
// is not written here.
func (a *API) networkWritable(w http.ResponseWriter) bool {
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return false
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change network there")
		return false
	}
	return true
}

// onOff reads on, off and, where a host's entry may take every host's,
// inherit (nil).
func onOff(key, v string, host bool) (set bool, val *bool, err error) {
	switch v {
	case "":
		return false, nil, nil
	case "on", "off":
		b := v == "on"
		return true, &b, nil
	case networkInherit:
		if host {
			return true, nil, nil
		}
	}
	if host {
		return false, nil, fmt.Errorf("%s: on, off or inherit", key)
	}
	return false, nil, fmt.Errorf("%s: on or off (inherit is for a host's own entry)", key)
}

// setNetwork writes what network says, for every host or one, into
// tempeh.yaml and reloads: every worker with cluster.redis.
func (a *API) setNetwork(w http.ResponseWriter, r *http.Request) {
	var req NetworkSettings
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	host := strings.TrimSpace(req.Host)
	forHost := !(host == "" || host == "*" || strings.EqualFold(host, "all"))
	setGRPC, grpc, err := onOff("grpc", req.GRPC, forHost)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	setTCIP, tcip, err := onOff("true_client_ip", req.TrueClientIP, forHost)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var country *string // the name to write: "" for none
	setCountry := req.CountryHeader != nil
	if setCountry {
		switch c := strings.TrimSpace(*req.CountryHeader); {
		case c == networkInherit && forHost:
		case c == networkInherit:
			writeErr(w, http.StatusBadRequest, "country_header: inherit is for a host's own entry")
			return
		case c == "":
			country = &c
		default:
			name, err := config.CountryHeaderName(c)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "country_header: "+err.Error())
				return
			}
			country = &name
		}
	}
	var pseudo *string
	setPseudo := req.PseudoIPv4 != ""
	switch req.PseudoIPv4 {
	case "":
	case "off", "add", "overwrite":
		pseudo = &req.PseudoIPv4
	case networkInherit:
		if !forHost {
			writeErr(w, http.StatusBadRequest, "pseudo_ipv4: inherit is for a host's own entry")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "pseudo_ipv4: off, add or overwrite (for a host also inherit)")
		return
	}
	var override *string
	setOverride := req.MethodOverride != ""
	switch req.MethodOverride {
	case "":
	case "drop", "keep":
		override = &req.MethodOverride
	case networkInherit:
		if !forHost {
			writeErr(w, http.StatusBadRequest, "method_override: inherit is for a host's own entry")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "method_override: drop or keep (for a host also inherit)")
		return
	}
	if !setGRPC && !setTCIP && !setCountry && !setPseudo && !setOverride {
		writeErr(w, http.StatusBadRequest, "grpc, country_header, true_client_ip, pseudo_ipv4 or method_override: what to change")
		return
	}
	cfg := a.Config()
	var ops []ConfigOp
	if !forHost {
		all := cfg.NetworkFor("")
		note(r, "host", "all", "before", fmt.Sprintf("grpc %v, country_header %q, true_client_ip %v, pseudo_ipv4 %s, method_override %s",
			all.GRPC, all.CountryHeader, all.TrueClientIP, all.PseudoIPv4, all.MethodOverride))
		if setGRPC {
			note(r, "grpc", *grpc)
			if *grpc != all.GRPC {
				ops = append(ops, ConfigOp{Set: []string{"network", "grpc"}, Value: *grpc})
			}
		}
		if setCountry {
			note(r, "country_header", *country)
			if *country != all.CountryHeader {
				ops = append(ops, ConfigOp{Set: []string{"network", "country_header"}, Value: *country})
			}
		}
		if setTCIP {
			note(r, "true_client_ip", *tcip)
			if *tcip != all.TrueClientIP {
				ops = append(ops, ConfigOp{Set: []string{"network", "true_client_ip"}, Value: *tcip})
			}
		}
		if setPseudo {
			note(r, "pseudo_ipv4", *pseudo)
			if *pseudo != all.PseudoIPv4 {
				ops = append(ops, ConfigOp{Set: []string{"network", "pseudo_ipv4"}, Value: *pseudo})
			}
		}
		if setOverride {
			note(r, "method_override", *override)
			if *override != all.MethodOverride {
				ops = append(ops, ConfigOp{Set: []string{"network", "method_override"}, Value: *override})
			}
		}
	} else {
		p, ok := config.HostPattern(host)
		if !ok || p == "*" {
			writeErr(w, http.StatusBadRequest, "host: a host name, an address, *.domain or all")
			return
		}
		// The entry as it is, with what the request changes: a key left
		// out stays.
		var was NetworkHostDoc
		for _, h := range networkHosts(cfg) {
			if h.Host == p {
				was = NetworkHostDoc{GRPC: h.GRPC, CountryHeader: h.CountryHeader, TrueClientIP: h.TrueClientIP, PseudoIPv4: h.PseudoIPv4,
					MethodOverride: h.MethodOverride}
			}
		}
		now := was
		if setGRPC {
			now.GRPC = grpc
		}
		if setCountry {
			now.CountryHeader = country
		}
		if setTCIP {
			now.TrueClientIP = tcip
		}
		if setPseudo {
			now.PseudoIPv4 = pseudo
		}
		if setOverride {
			now.MethodOverride = override
		}
		note(r, "host", p, "entry", now.text(), "before", was.text())
		switch {
		case now.empty():
			writeErr(w, http.StatusBadRequest, "a host's own entry sets grpc, country_header, true_client_ip, pseudo_ipv4 or method_override: DELETE it to take every host's")
			return
		case now.text() != was.text():
			ops = append(ops, ConfigOp{Set: []string{"network", "hosts", p}, KeyHost: true, Shape: ShapeNetworkHost, Value: now})
		}
	}
	if len(ops) == 0 {
		a.networkReport(w, r)
		return
	}
	if !a.networkWritable(w) || !a.inFile(w, r, ops...) {
		return
	}
	a.networkReport(w, r)
}

// text is the entry in words, for the audit record and to compare.
func (d NetworkHostDoc) text() string {
	var parts []string
	if d.GRPC != nil {
		parts = append(parts, fmt.Sprintf("grpc %v", *d.GRPC))
	}
	if d.CountryHeader != nil {
		parts = append(parts, fmt.Sprintf("country_header %q", *d.CountryHeader))
	}
	if d.TrueClientIP != nil {
		parts = append(parts, fmt.Sprintf("true_client_ip %v", *d.TrueClientIP))
	}
	if d.PseudoIPv4 != nil {
		parts = append(parts, "pseudo_ipv4 "+*d.PseudoIPv4)
	}
	if d.MethodOverride != nil {
		parts = append(parts, "method_override "+*d.MethodOverride)
	}
	if len(parts) == 0 {
		return "every host's"
	}
	return strings.Join(parts, ", ")
}

// removeNetworkHost takes a host's entry out of network.hosts: it takes
// every host's again.
func (a *API) removeNetworkHost(w http.ResponseWriter, r *http.Request) {
	p, ok := config.HostPattern(r.PathValue("host"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "host: a host name, an address or *.domain")
		return
	}
	note(r, "host", p)
	hosts := networkHosts(a.Config())
	if !slices.ContainsFunc(hosts, func(h NetworkHost) bool { return h.Host == p }) {
		writeErr(w, http.StatusNotFound, "network.hosts has no entry for "+p)
		return
	}
	op := ConfigOp{Delete: []string{"network", "hosts", p}, KeyHost: true}
	if len(hosts) == 1 {
		op = ConfigOp{Delete: []string{"network", "hosts"}} // the last: no empty hosts: {} left behind
	}
	if !a.networkWritable(w) || !a.inFile(w, r, op) {
		return
	}
	a.networkReport(w, r)
}
