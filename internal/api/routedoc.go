package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"

	"gopkg.in/yaml.v3"
)

// The routes of a host and the backends, as the dashboard reads them from
// tempeh.yaml and writes them back: the file's own words (durations as
// written, no defaults filled in), in a readable order, with nothing that
// is not set. One route is written as a mapping, an upstream of one plain
// address as that address, as people write them. The same form goes to
// the other workers (cluster.redis) as JSON and comes back from it
// unchanged, so every file gets the same YAML (ConfigOp.Shape).

// AddressDoc is one address of an upstream.
type AddressDoc struct {
	URL    string `yaml:"url" json:"url"`
	Weight int    `yaml:"weight,omitempty" json:"weight,omitempty"`
	Backup bool   `yaml:"backup,omitempty" json:"backup,omitempty"`
	// Secret: the URL is shown without the user, password and query it has
	// in tempeh.yaml, and this token stands for it; sent back with it, the
	// file's URL stays (routing.go).
	Secret string `yaml:"-" json:"secret,omitempty"`
}

func (a AddressDoc) plain() bool { return a.Weight <= 1 && !a.Backup }

// UpstreamDoc is an upstream: one address or several.
type UpstreamDoc []AddressDoc

// MarshalYAML writes one plain address as its URL, plain addresses as a
// list of URLs, and the others as mappings among them.
func (u UpstreamDoc) MarshalYAML() (any, error) {
	if len(u) == 1 && u[0].plain() {
		return u[0].URL, nil
	}
	out := make([]any, len(u))
	for i, a := range u {
		if a.plain() {
			out[i] = a.URL
		} else {
			out[i] = a
		}
	}
	return out, nil
}

// UnmarshalYAML reads an address, or a list of addresses and mappings.
func (u *UpstreamDoc) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*u = UpstreamDoc{{URL: n.Value}}
		return nil
	case yaml.SequenceNode:
		out := make(UpstreamDoc, 0, len(n.Content))
		for _, item := range n.Content {
			var a AddressDoc
			switch item.Kind {
			case yaml.ScalarNode:
				a.URL = item.Value
			case yaml.MappingNode:
				if err := item.Decode(&a); err != nil {
					return err
				}
			default:
				return fmt.Errorf("line %d: an address, or {url, weight, backup}", item.Line)
			}
			out = append(out, a)
		}
		*u = out
		return nil
	}
	return fmt.Errorf("line %d: an address, or a list of them", n.Line)
}

// UnmarshalJSON takes an address, or a list of addresses and objects.
func (u *UpstreamDoc) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*u = UpstreamDoc{{URL: one}}
		return nil
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return errors.New("upstream: an address, or a list of them")
	}
	out := make(UpstreamDoc, 0, len(raw))
	for _, r := range raw {
		var a AddressDoc
		if json.Unmarshal(r, &a.URL) != nil {
			if err := strictJSON(r, &a); err != nil {
				return errors.New("upstream: an address, or {url, weight, backup}")
			}
		}
		out = append(out, a)
	}
	*u = out
	return nil
}

// HealthDoc is a health check.
type HealthDoc struct {
	Path     string `yaml:"path,omitempty" json:"path,omitempty"`
	Interval string `yaml:"interval,omitempty" json:"interval,omitempty"`
	Timeout  string `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Status   []int  `yaml:"status,omitempty" json:"status,omitempty"`
	Host     string `yaml:"host,omitempty" json:"host,omitempty"`
	Port     int    `yaml:"port,omitempty" json:"port,omitempty"`
	Fall     int    `yaml:"fall,omitempty" json:"fall,omitempty"`
	Rise     int    `yaml:"rise,omitempty" json:"rise,omitempty"`
}

// TimeoutDoc is a route's or backend's timeouts.
type TimeoutDoc struct {
	Connect  string `yaml:"connect,omitempty" json:"connect,omitempty"`
	Response string `yaml:"response,omitempty" json:"response,omitempty"`
	Read     string `yaml:"read,omitempty" json:"read,omitempty"`
	Idle     string `yaml:"idle,omitempty" json:"idle,omitempty"`
}

// BalanceDoc is how requests spread over an upstream's addresses.
type BalanceDoc struct {
	Method    string `yaml:"method,omitempty" json:"method,omitempty"`
	SlowStart string `yaml:"slow_start,omitempty" json:"slow_start,omitempty"`
	Sticky    string `yaml:"sticky,omitempty" json:"sticky,omitempty"`
	Cookie    string `yaml:"cookie,omitempty" json:"cookie,omitempty"`
}

// RouteDoc is one route, in the order people read one: what it picks,
// then where it goes.
type RouteDoc struct {
	Name        string      `yaml:"name,omitempty" json:"name,omitempty"`
	Path        string      `yaml:"path,omitempty" json:"path,omitempty"`
	Methods     []string    `yaml:"methods,omitempty" json:"methods,omitempty"`
	When        string      `yaml:"when,omitempty" json:"when,omitempty"`
	StripPrefix bool        `yaml:"strip_prefix,omitempty" json:"strip_prefix,omitempty"`
	Backend     string      `yaml:"backend,omitempty" json:"backend,omitempty"`
	Upstream    UpstreamDoc `yaml:"upstream,omitempty" json:"upstream,omitempty"`
	Host        string      `yaml:"host,omitempty" json:"host,omitempty"`
	SNIFromHost bool        `yaml:"sni_from_host,omitempty" json:"sni_from_host,omitempty"`
	TLSVerify   string      `yaml:"tls_verify,omitempty" json:"tls_verify,omitempty"`
	PostQuantum string      `yaml:"post_quantum,omitempty" json:"post_quantum,omitempty"`
	Health      *HealthDoc  `yaml:"health,omitempty" json:"health,omitempty"`
	Timeout     *TimeoutDoc `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Balance     *BalanceDoc `yaml:"balance,omitempty" json:"balance,omitempty"`
	Guarded     bool        `yaml:"guarded,omitempty" json:"guarded,omitempty"`
}

// RouteListDoc is a host's routes: one is written as a mapping.
type RouteListDoc []RouteDoc

// MarshalYAML writes one route as a mapping, several as a list.
func (l RouteListDoc) MarshalYAML() (any, error) {
	if len(l) == 1 {
		return l[0], nil
	}
	return []RouteDoc(l), nil
}

// UnmarshalYAML reads one route or a list of them.
func (l *RouteListDoc) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.MappingNode:
		var r RouteDoc
		if err := n.Decode(&r); err != nil {
			return err
		}
		*l = RouteListDoc{r}
		return nil
	case yaml.SequenceNode:
		var list []RouteDoc
		if err := n.Decode(&list); err != nil {
			return err
		}
		*l = list
		return nil
	}
	return fmt.Errorf("line %d: a route, or a list of routes", n.Line)
}

// UnmarshalJSON takes one route or a list of them.
func (l *RouteListDoc) UnmarshalJSON(b []byte) error {
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		var list []RouteDoc
		if err := strictJSON(b, &list); err != nil {
			return fmt.Errorf("routes: %w", err)
		}
		*l = list
		return nil
	}
	var r RouteDoc
	if err := strictJSON(b, &r); err != nil {
		return fmt.Errorf("routes: a route, or a list of routes: %w", err)
	}
	*l = RouteListDoc{r}
	return nil
}

// BackendDoc is one backend.
type BackendDoc struct {
	Upstream    UpstreamDoc `yaml:"upstream,omitempty" json:"upstream,omitempty"`
	Host        string      `yaml:"host,omitempty" json:"host,omitempty"`
	SNIFromHost bool        `yaml:"sni_from_host,omitempty" json:"sni_from_host,omitempty"`
	TLSVerify   string      `yaml:"tls_verify,omitempty" json:"tls_verify,omitempty"`
	PostQuantum string      `yaml:"post_quantum,omitempty" json:"post_quantum,omitempty"`
	Health      *HealthDoc  `yaml:"health,omitempty" json:"health,omitempty"`
	Timeout     *TimeoutDoc `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Balance     *BalanceDoc `yaml:"balance,omitempty" json:"balance,omitempty"`
	Guarded     bool        `yaml:"guarded,omitempty" json:"guarded,omitempty"`
}

// Shapes of ConfigOp.Value that are decoded back into these forms when
// another worker passes them on.
const (
	ShapeRoutes  = "routes"  // a RouteListDoc
	ShapeBackend = "backend" // a BackendDoc
	// ShapeThresholds: an engine.Thresholds, written challenge, tarpit, block.
	ShapeThresholds = "thresholds"
	// ShapeRoomHost: a RoomHostDoc, an entry of waiting_room.hosts.
	ShapeRoomHost = "room_host"
	// ShapeNetworkHost: a NetworkHostDoc, an entry of network.hosts.
	ShapeNetworkHost = "network_host"
	// ShapeRobotsHost: a config.RobotsHost, an entry of robots.hosts.
	ShapeRobotsHost = "robots_host"
)

// reshape decodes v, as JSON brought it, into the form shape names.
func reshape(shape string, v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	switch shape {
	case ShapeRoutes:
		var l RouteListDoc
		err = json.Unmarshal(b, &l)
		return l, err
	case ShapeBackend:
		var d BackendDoc
		err = json.Unmarshal(b, &d)
		return d, err
	case ShapeThresholds:
		var th engine.Thresholds
		err = json.Unmarshal(b, &th)
		return th, err
	case ShapeRoomHost:
		var d RoomHostDoc
		err = json.Unmarshal(b, &d)
		return d, err
	case ShapeNetworkHost:
		var d NetworkHostDoc
		err = json.Unmarshal(b, &d)
		return d, err
	case ShapeRobotsHost:
		var d config.RobotsHost
		if err = strictJSON(b, &d); err == nil {
			err = config.CheckRobotsHost(d) // what another worker passed on loads here too
		}
		return d, err
	}
	return nil, fmt.Errorf("a change of a shape this worker does not know: %q", shape)
}

// strictJSON decodes b into v refusing keys v does not have: a key
// mistyped (whne, metods) must not leave a condition out unnoticed.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
