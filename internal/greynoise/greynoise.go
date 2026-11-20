// Package greynoise asks GreyNoise (greynoise.io) what it knows of the
// addresses tempeh finds suspicious: whether they scan the internet at
// large (noise), belong to a common business service (RIOT), and whether
// GreyNoise calls them benign or malicious. Rules see the answer as
// client.greynoise.
//
// The lookups run on internal/lookup, as every service's do: never on a
// request's path, the most suspicious clients first, within a daily limit
// and the allowance GreyNoise reports, shared between workers. This
// package says how to ask GreyNoise and how to read what it says.
package greynoise

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/lookup"
)

// Options configure the lookups. The key is set on the dashboard (kept as a
// secret) or with TEMPEH_GREYNOISE_KEY, never in tempeh.yaml.
type Options = lookup.Options

// Client looks addresses up at GreyNoise and keeps the answers.
type Client = lookup.Client[engine.GreyNoise]

// Shared, Allowance, Failure and Status are the engine's.
type (
	Shared    = lookup.Shared
	Allowance = lookup.Allowance
	Failure   = lookup.Failure
	Status    = lookup.Status
)

// ErrFull: today's lookups, or GreyNoise's allowance, are used up.
var ErrFull = lookup.ErrFull

// API is GreyNoise's community endpoint; the address goes after it.
const API = "https://api.greynoise.io/v3/community/"

// Defaults are the options without a greynoise section.
func Defaults() Options {
	return Options{DailyLimit: 100, Cache: service.Cache, MinScore: 30}
}

// Lookable reports whether addr is one GreyNoise may be asked about: a
// public unicast address, not a Tor circuit.
func Lookable(addr netip.Addr) bool { return lookup.Lookable(addr) }

// New makes a client; shared may be nil.
func New(opt Options, shared Shared, log *slog.Logger) *Client {
	return lookup.New(service, opt, shared, log)
}

// service is GreyNoise's community API: GET with the address in the path,
// the key (if any) in its key header.
var service = lookup.Service[engine.GreyNoise]{
	ID:    "greynoise",
	Title: "GreyNoise",
	Cache: 24 * time.Hour,
	Request: func(ctx context.Context, addr netip.Addr, o *Options) (*http.Request, error) {
		api := API
		if o.Endpoint != "" {
			api = o.Endpoint
		}
		req, err := http.NewRequestWithContext(ctx, "GET", api+addr.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "tempeh")
		if o.Key != "" {
			req.Header.Set("key", o.Key)
		}
		return req, nil
	},
	Read: read,
}

// community is GreyNoise's answer.
type community struct {
	Noise          bool   `json:"noise"`
	RIOT           bool   `json:"riot"`
	Classification string `json:"classification"`
	Name           string `json:"name"`
}

// read reads GreyNoise's answer; 404 is an address it never saw.
func read(status int, body []byte, _ *Options) (*engine.GreyNoise, error) {
	var a community
	if err := json.Unmarshal(body, &a); err != nil && status == http.StatusOK {
		return nil, errors.New("greynoise: an answer that is not JSON")
	}
	return &engine.GreyNoise{Seen: status == http.StatusOK && (a.Noise || a.RIOT),
		Classification: oneOf(a.Classification, "benign", "malicious", "unknown"),
		Noise:          a.Noise, RIOT: a.RIOT, Name: lookup.Clip(a.Name, 100)}, nil
}

func oneOf(s string, allowed ...string) string {
	for _, a := range allowed {
		if s == a {
			return s
		}
	}
	return ""
}
