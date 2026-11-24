package learn

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/pattern"
)

// Staged attacks against a week of a shop's ordinary traffic: what is
// normal is learned, the attack is played, and the anomalies that open and
// the rules suggested are held against what the attack was. The traffic
// carries what tempeh would have decided of it: a score from its checks, a
// block from its rules.

// hit is one request of a scenario, as tempeh decided it.
type hit struct {
	route, path, method, ua, uaFamily, ja4, h1, country, network, client string
	status, score                                                        int
	blocked                                                              bool
}

const (
	chromeJA4    = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	firefoxJA4   = "t13d1715h2_5b57614c22b0_3d5424432f57"
	headlessJA4  = "t13d1513h2_8daaf6152771_02713d6af862" // Chrome's ciphers, a headless build's extensions
	pythonJA4    = "t13d0912h1_c866b44c5a26_b9b1c2b1d3a0"
	chromeH1     = "h1-chrome"
	pythonH1     = "h1-python"
	chromeUA     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	firefoxUA    = "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"
	shopHost     = "shop.example.com"
	goodNetworks = 12
)

// scenario is a week of traffic, then what is played on it.
type scenario struct {
	t     *testing.T
	l     *Learner
	now   time.Time
	rng   *rand.Rand
	ring  []pattern.Request // the decisions in memory: the newest last
	kinds []bool            // ring[i] is a target (else good, or neither: not kept)
	opens []Change
}

func newScenario(t *testing.T) *scenario {
	s := &scenario{t: t, now: time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC), rng: rand.New(rand.NewPCG(1, 2))}
	s.l = New(Config{})
	s.l.now = func() time.Time { return s.now }
	return s
}

// visitor is an ordinary shopper: a browser from one of the usual
// networks, on the shop's pages.
func (s *scenario) visitor() hit {
	browser := s.rng.IntN(3)
	h := hit{route: []string{"/", "/products/:id", "/products/:id", "/cart", "/search", "/login"}[s.rng.IntN(6)], method: "GET", status: 200,
		country: []string{"AT", "DE", "DE", "CH"}[s.rng.IntN(4)], network: fmt.Sprint("AS", 8400+s.rng.IntN(goodNetworks)),
		client: fmt.Sprint("ip-", s.rng.IntN(3000)), ua: chromeUA, uaFamily: "chrome", ja4: chromeJA4, h1: chromeH1}
	if browser == 2 {
		h.ua, h.uaFamily, h.ja4 = firefoxUA, "firefox", firefoxJA4
	}
	if h.route == "/products/:id" {
		h.path = fmt.Sprint("/products/", s.rng.IntN(500))
	}
	if h.route == "/login" && s.rng.IntN(10) == 0 {
		h.method, h.status = "POST", 302
	}
	return h
}

// perMinute is the shop's visitors a minute at an hour: few at night, most
// in the evening.
func perMinute(hour int) int {
	return []int{4, 3, 2, 2, 2, 3, 5, 8, 12, 15, 16, 16, 18, 16, 15, 15, 16, 18, 22, 26, 28, 24, 14, 8}[hour]
}

// add learns h and keeps it in memory, as tempeh would have.
func (s *scenario) add(h hit, at time.Time) {
	path := h.path
	if path == "" {
		path = h.route
	}
	sm := Sample{Time: at, Host: shopHost, Route: h.route, Status: h.status, Allowed: !h.blocked, Stopped: h.blocked, Score: h.score, Client: h.client,
		Country: h.country, Network: h.network, JA4: h.ja4, UAFamily: h.uaFamily}
	s.l.Add(sm)
	good, target := s.l.Good(sm), s.l.Suspicious(sm)
	if !good && !target {
		return
	}
	asn := ""
	if len(h.network) > 2 {
		asn = h.network[2:]
	}
	fs := []pattern.Feature{{Kind: pattern.Route, Value: h.route}, {Kind: pattern.Method, Value: h.method}, {Kind: pattern.UA, Value: h.ua},
		{Kind: pattern.UAFamily, Value: h.uaFamily}, {Kind: pattern.JA4, Value: h.ja4}, {Kind: pattern.H1, Value: h.h1},
		{Kind: pattern.Country, Value: h.country}, {Kind: pattern.Network, Value: asn}}
	if path != h.route {
		fs = append(fs, pattern.Feature{Kind: pattern.Path, Value: path})
	}
	s.ring = append(s.ring, pattern.Request{Features: fs, Stopped: h.blocked})
	s.kinds = append(s.kinds, target)
	if len(s.ring) > 20000 {
		s.ring, s.kinds = s.ring[1:], s.kinds[1:]
	}
}

// minutes plays n minutes: the shop's visitors (times extra), and what
// attack(i) adds in minute i, then a tick.
func (s *scenario) minutes(n int, extra float64, attack func(i int) []hit) {
	for i := 0; i < n; i++ {
		v := int(float64(perMinute(s.now.Hour())) * extra)
		for j := 0; j < v; j++ {
			s.add(s.visitor(), s.now.Add(time.Duration(j*60/max(v, 1))*time.Second))
		}
		if attack != nil {
			for j, h := range attack(i) {
				s.add(h, s.now.Add(time.Duration(j%60)*time.Second))
			}
		}
		s.now = s.now.Add(time.Minute)
		for _, c := range s.l.Tick() {
			if c.Opened {
				s.opens = append(s.opens, c)
			}
		}
	}
}

// week learns eight days of the shop, to the evening of the ninth.
func (s *scenario) week() {
	s.minutes(8*24*60+19*60, 1, nil)
	if len(s.opens) != 0 {
		s.t.Fatalf("anomalies in the ordinary week: %+v", s.opens[0].Anomaly)
	}
}

// opened says whether an anomaly of metric opened on route ("" the host).
func (s *scenario) opened(metric, route string) bool {
	for _, c := range s.opens {
		if c.Anomaly.Metric == metric && c.Anomaly.Route == route {
			return true
		}
	}
	return false
}

// suggest is what pattern.Find suggests from the last n minutes' targets.
func (s *scenario) suggest(lastTargets int) []pattern.Suggestion {
	var targets, good []pattern.Request
	for i := len(s.ring) - 1; i >= 0; i-- {
		if s.kinds[i] {
			if len(targets) < lastTargets {
				targets = append(targets, s.ring[i])
			}
		} else {
			good = append(good, s.ring[i])
		}
	}
	known := func(kind, value string) bool {
		switch kind {
		case pattern.Country:
			return s.l.Known(shopHost, Country, value)
		case pattern.Network:
			return s.l.Known(shopHost, Network, "AS"+value)
		case pattern.JA4:
			return s.l.Known(shopHost, JA4, value)
		case pattern.UAFamily:
			return s.l.Known(shopHost, UAFamily, value)
		case pattern.Route:
			return s.l.KnownRoute(shopHost, value)
		}
		return false
	}
	return pattern.Find(targets, good, pattern.Options{Known: known, Scope: []pattern.Feature{{Kind: pattern.Host, Value: shopHost}}})
}

// noVisitorHit fails if a suggestion would stop an ordinary visitor.
func (s *scenario) noVisitorHit(sug []pattern.Suggestion) {
	for i := 0; i < 2000; i++ {
		h := s.visitor()
		path := h.path
		if path == "" {
			path = h.route
		}
		have := map[pattern.Feature]bool{{Kind: pattern.Host, Value: shopHost}: true, {Kind: pattern.Route, Value: h.route}: true,
			{Kind: pattern.Method, Value: h.method}: true, {Kind: pattern.UA, Value: h.ua}: true, {Kind: pattern.UAFamily, Value: h.uaFamily}: true,
			{Kind: pattern.JA4, Value: h.ja4}: true, {Kind: pattern.H1, Value: h.h1}: true, {Kind: pattern.Country, Value: h.country}: true,
			{Kind: pattern.Network, Value: h.network[2:]}: true, {Kind: pattern.Path, Value: path}: true}
		for _, sg := range sug {
			all := true
			for _, f := range sg.Features {
				all = all && have[f]
			}
			if all {
				s.t.Fatalf("%q would stop an ordinary visitor", sg.Title)
			}
		}
	}
}

// has says whether a suggestion has a feature of kind with value.
func has(sg pattern.Suggestion, kind, value string) bool {
	for _, f := range sg.Features {
		if f.Kind == kind && f.Value == value {
			return true
		}
	}
	return false
}

// Credential stuffing: thousands of addresses from networks the shop never
// saw post to its login with a browser's user-agent and a script's TLS;
// tempeh scores the mismatch, lets them through, and the login says 401.
func TestScenarioCredentialStuffing(t *testing.T) {
	s := newScenario(t)
	s.week()
	s.minutes(10, 1, func(i int) []hit {
		out := make([]hit, 120)
		for j := range out {
			out[j] = hit{route: "/login", method: "POST", status: 401, score: 40, ua: chromeUA, uaFamily: "chrome", ja4: pythonJA4, h1: pythonH1,
				country: []string{"BR", "VN", "ID", "US"}[j%4], network: fmt.Sprint("AS", 60000+(i*120+j)%400), client: fmt.Sprint("stuff-", i*120+j)}
		}
		return out
	})
	if !s.opened(Requests, "/login") || !s.opened(Errors4xx, "/login") || !s.opened(NovelNetwork, "") || !s.opened(NovelJA4, "") {
		t.Errorf("anomalies: %+v", s.opens)
	}
	sug := s.suggest(1200)
	if len(sug) == 0 || sug[0].Hits < 1000 || !has(sug[0], pattern.JA4, pythonJA4) && !has(sug[0], pattern.H1, pythonH1) {
		t.Fatalf("suggestions: %+v", sug)
	}
	s.noVisitorHit(sug)
}

// A scan: one tool asks for hundreds of paths the shop never had; tempeh's
// rules block most, the rest are 404.
func TestScenarioScan(t *testing.T) {
	s := newScenario(t)
	s.week()
	s.minutes(8, 1, func(i int) []hit {
		out := make([]hit, 200)
		for j := range out {
			p := fmt.Sprintf("/%s.php", []string{"wp-admin", "phpmyadmin", ".env", "backup", "config", "xmlrpc"}[j%6]) + fmt.Sprint("?", i*200+j)
			out[j] = hit{route: p, path: p, method: "GET", status: 404, score: 60, blocked: j%3 != 0, ua: "Mozilla/5.00 (Nikto/2.5.0)", uaFamily: "nikto",
				ja4: pythonJA4, h1: pythonH1, country: "NL", network: "AS14061", client: "scanner-1"}
		}
		return out
	})
	if !s.opened(Errors4xx, "") || !s.opened(Blocked, "") || !s.opened(NovelUAFamily, "") {
		t.Errorf("anomalies: %+v", s.opens)
	}
	sug := s.suggest(1600)
	if len(sug) == 0 || !has(sug[0], pattern.UAFamily, "nikto") || sug[0].Hits != 1600 {
		t.Fatalf("suggestions: %+v", sug)
	}
	s.noVisitorHit(sug)
}

// A scraper spread over residential proxies: browser user-agents, a
// headless build's TLS, every product page; swarm detection scores it, and
// tempeh lets it through.
func TestScenarioSpreadScraper(t *testing.T) {
	s := newScenario(t)
	s.week()
	s.minutes(10, 1, func(i int) []hit {
		out := make([]hit, 150)
		for j := range out {
			n := i*150 + j
			out[j] = hit{route: "/products/:id", path: fmt.Sprint("/products/", n%500), method: "GET", status: 200, score: 30, ua: chromeUA,
				uaFamily: "chrome", ja4: headlessJA4, h1: chromeH1, country: []string{"AT", "DE"}[n%2], network: fmt.Sprint("AS", 8400+n%goodNetworks),
				client: fmt.Sprint("res-", n)}
		}
		return out
	})
	if !s.opened(Requests, "/products/:id") || !s.opened(Clients, "/products/:id") {
		t.Errorf("anomalies: %+v", s.opens)
	}
	sug := s.suggest(1500)
	if len(sug) == 0 || !has(sug[0], pattern.JA4, headlessJA4) {
		t.Fatalf("suggestions: %+v", sug)
	}
	s.noVisitorHit(sug)
}

// A newsletter brings three times the shop's own visitors: an anomaly may
// say so, but nothing is suggested against them.
func TestScenarioRealSurge(t *testing.T) {
	s := newScenario(t)
	s.week()
	s.minutes(20, 3, nil)
	if sug := s.suggest(5000); len(sug) != 0 {
		t.Errorf("rules against real visitors: %+v", sug)
	}
	for _, c := range s.opens {
		if novel(metricIndex(c.Anomaly.Metric)) {
			t.Errorf("the shop's own visitors were new: %+v", c.Anomaly)
		}
	}
}

// Traffic that grows a little every day, for two weeks, teaches the normal
// as it goes, without an anomaly; tomorrow's flood is one still.
func TestScenarioSlowGrowth(t *testing.T) {
	s := newScenario(t)
	for d := 0; d < 16; d++ {
		s.minutes(24*60, 1+0.05*float64(d), nil)
	}
	if len(s.opens) != 0 {
		t.Fatalf("growth of 5%% a day opened: %+v", s.opens[0].Anomaly)
	}
	s.minutes(19*60, 1.8, nil)
	s.opens = nil
	s.minutes(6, 10, nil)
	if !s.opened(Requests, "") && !s.opened(Requests, "/products/:id") {
		t.Errorf("ten times the traffic after the growth was no anomaly: %+v", s.opens)
	}
}
