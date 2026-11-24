package stats

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestQuery(t *testing.T) {
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0) // start of a minute
	a.now = func() time.Time { return base.Add(4*time.Minute + 30*time.Second) }

	for m := 0; m < 5; m++ {
		ts := base.Add(time.Duration(m) * time.Minute)
		for i := 0; i < 10; i++ {
			a.Add(Observation{Time: ts, Action: "allow", ShadowAction: "allow", Category: "browser", Client: "198.51.100.1", Path: "/", Status: 200})
		}
		a.Add(Observation{Time: ts, Action: "block", ShadowAction: "block", Category: "scanner", Client: "203.0.113.9",
			Path: "/.env", Rules: []string{"sensitive-files"}, Status: 403})
	}
	rep := a.Query(5*time.Minute, time.Minute, 5)
	if rep.Totals["requests"] != 55 || rep.Totals["block"] != 5 || rep.Totals["allow"] != 50 {
		t.Fatalf("totals %v", rep.Totals)
	}
	if len(rep.Series) != 5 || rep.Series[0].Requests != 11 {
		t.Fatalf("series %+v", rep.Series)
	}
	if got := rep.Top[BlockedClients]; len(got) != 1 || got[0].Key != "203.0.113.9" || got[0].Count != 5 {
		t.Errorf("blocked clients %+v", got)
	}
	if got := rep.Top[Rules]; len(got) != 1 || got[0].Count != 5 {
		t.Errorf("rules %+v", got)
	}

	// A 2-minute window only sees the last two buckets.
	if rep := a.Query(2*time.Minute, time.Minute, 5); rep.Totals["requests"] != 22 {
		t.Errorf("2m window: %v", rep.Totals)
	}
	// Coarser steps merge buckets.
	if rep := a.Query(5*time.Minute, 5*time.Minute, 5); rep.Totals["requests"] != 55 {
		t.Errorf("5m step: %v", rep.Totals)
	}
}

// Every country seen is in the report with its true count, whatever the
// top-N and however small the top tables: the map needs them all. The top
// tables would drop the rare ones and give their counts to others.
func TestCountriesExact(t *testing.T) {
	a := New(time.Hour, 4) // tables of 4: fewer than the countries
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	a.now = func() time.Time { return base.Add(30 * time.Second) }
	a.TrackHosts([]string{"app.example"}, 4) // the host's aggregates take its clock
	var codes []string
	for c := 'A'; c <= 'T'; c++ { // AA..TT: 20 countries, more than hostTopK
		codes = append(codes, string([]rune{c, c}))
	}
	for i, c := range codes {
		for range i + 1 {
			a.Add(Observation{Time: base, Host: "app.example", Action: "allow", Country: c, Path: "/"})
		}
	}
	check := func(what string, got []KV) {
		t.Helper()
		if len(got) != len(codes) || got[0] != (KV{"TT", 20}) || got[len(got)-1] != (KV{"AA", 1}) {
			t.Fatalf("%s: %+v", what, got)
		}
		var sum uint64
		for _, kv := range got {
			sum += kv.Count
		}
		if sum != 210 {
			t.Fatalf("%s: %d requests, want 210", what, sum)
		}
	}
	rep := a.Query(time.Minute, time.Minute, 3)
	if len(rep.Top[Countries]) != 3 || rep.Top[Countries][0].Key != "TT" {
		t.Errorf("top countries %+v", rep.Top[Countries])
	}
	check("all hosts", rep.Countries)
	one, ok := a.QueryHost("app.example", time.Minute, time.Minute, 3)
	if !ok {
		t.Fatal("no host report")
	}
	check("one host", one.Countries)

	// A proxy that forwards made-up codes gets no more than maxCountries.
	b := New(time.Hour, 4)
	b.now = a.now
	for i := range 2000 {
		b.Add(Observation{Time: base, Action: "allow", Country: fmt.Sprintf("%02d", i%1000), Path: "/"})
	}
	if got := b.Query(time.Minute, time.Minute, 3).Countries; len(got) != maxCountries {
		t.Errorf("%d countries kept, want %d", len(got), maxCountries)
	}
}

// Many distinct values must not grow memory, and a frequent key survives.
func TestTopKBounded(t *testing.T) {
	a := New(time.Minute, 16)
	now := time.Now()
	a.now = func() time.Time { return now }
	for i := 0; i < 50_000; i++ {
		a.Add(Observation{Time: now, Action: "block", Client: fmt.Sprintf("10.0.%d.%d", i/256, i%256), Path: "/x"})
		if i%10 == 0 {
			a.Add(Observation{Time: now, Action: "block", Client: "192.0.2.66", Path: "/x"})
		}
	}
	b := &a.buckets[0]
	if n := len(b.top[Clients].m); n > 16 {
		t.Fatalf("top-k grew to %d", n)
	}
	rep := a.Query(time.Minute, time.Minute, 3)
	if rep.Top[BlockedClients][0].Key != "192.0.2.66" {
		t.Errorf("frequent client lost: %+v", rep.Top[BlockedClients])
	}
}

func TestHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM": "example.com", "example.com:8443": "example.com", "example.com.": "example.com",
		"[2001:db8::1]:443": "2001:db8::1", "198.51.100.7": "198.51.100.7", "": "", "bad host": "",
		"<script>": "", "a/b": "", strings.Repeat("a", 254): "",
	} {
		if got := Host(in); got != want {
			t.Errorf("Host(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHosts(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	obs := func(host, action string) Observation {
		return Observation{Time: now, Action: action, ShadowAction: action, Host: host, Client: "198.51.100.1", Path: "/"}
	}

	a := New(time.Hour, 8)
	a.now = func() time.Time { return now }
	a.TrackHosts(nil, 2)
	a.Add(obs("app.example", "allow"))
	a.Add(obs("app.example", "block"))
	a.Add(obs("shop.example", "allow"))
	a.Add(obs("third.example", "allow")) // no slot left: only in the overall stats
	if got := a.TrackedHosts(); len(got) != 2 || got[0] != "app.example" || got[1] != "shop.example" {
		t.Fatalf("tracked %v", got)
	}
	rep, ok := a.QueryHost("APP.example:443", time.Hour, time.Minute, 5)
	if !ok || rep.Totals["requests"] != 2 || rep.Totals["block"] != 1 {
		t.Fatalf("app: %v %v", ok, rep.Totals)
	}
	if _, ok := a.QueryHost("third.example", time.Hour, time.Minute, 5); ok {
		t.Error("third host got a slot")
	}
	if all := a.Query(time.Hour, time.Minute, 5); all.Totals["requests"] != 4 || len(all.Top[Hosts]) != 3 {
		t.Errorf("overall: %v %v", all.Totals, all.Top[Hosts])
	}
	if got := a.HostRequests(time.Hour); len(got) != 2 || got["app.example"] != 2 || got["shop.example"] != 1 {
		t.Errorf("host requests: %v", got)
	}

	// A slot idle for the whole retention period goes to a new host.
	later := now.Add(2 * time.Hour)
	a.now = func() time.Time { return later }
	a.Add(Observation{Time: later, Action: "allow", Host: "third.example"})
	if _, ok := a.QueryHost("third.example", time.Hour, time.Minute, 5); !ok {
		t.Error("idle slot not reused")
	}

	// Pinned hosts: only those, however many others show up.
	p := New(time.Hour, 8)
	p.now = func() time.Time { return now }
	p.TrackHosts([]string{"App.Example"}, 16)
	p.Add(obs("other.example", "allow"))
	p.Add(obs("app.example", "allow"))
	if got := p.TrackedHosts(); len(got) != 1 || got[0] != "app.example" {
		t.Errorf("pinned: %v", got)
	}

	// Without TrackHosts nothing is tracked per host.
	n := New(time.Hour, 8)
	n.Add(obs("app.example", "allow"))
	if len(n.TrackedHosts()) != 0 {
		t.Error("untracked aggregator has hosts")
	}
}

// A host tempeh refuses has a list of its own, and no slot of the served.
func TestRefusedHosts(t *testing.T) {
	a := New(time.Hour, 8)
	a.TrackHosts(nil, 2)
	now := time.Now()
	for _, h := range []string{"forgotten.example.net", "forgotten.example.net", "scan.example"} {
		a.Add(Observation{Time: now, Action: "block", RefusedHost: h, Status: 421})
	}
	a.Add(Observation{Time: now, Action: "allow", Host: "shop.example.com", Status: 200})
	rep := a.Query(time.Hour, time.Hour, 5)
	if got := rep.Top[MisdirectedHosts]; len(got) != 2 || got[0] != (KV{"forgotten.example.net", 2}) {
		t.Fatalf("refused hosts: %+v", got)
	}
	if got := rep.Top[Hosts]; len(got) != 1 || got[0].Key != "shop.example.com" {
		t.Fatalf("hosts served: %+v", got)
	}
	if hs := a.TrackedHosts(); len(hs) != 1 || hs[0] != "shop.example.com" {
		t.Fatalf("slots: %v", hs)
	}
}

// The TLS lists: each hello counts every cipher suite it offers, at most
// maxCiphers, and the others once.
func TestTLSTops(t *testing.T) {
	a := New(time.Hour, 8)
	now := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	a.now = func() time.Time { return now.Add(30 * time.Second) }
	browser := Observation{Time: now, Action: "allow", TLSVersion: "TLS 1.3", ALPN: "h2", CipherHash: "8daaf6152771", ExtensionHash: "e5627efa2ab1",
		Ciphers: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"}}
	for range 3 {
		a.Add(browser)
	}
	many := make([]string, 500)
	for i := range many {
		many[i] = "other"
	}
	a.Add(Observation{Time: now, Action: "block", TLSVersion: "TLS 1.2", ALPN: "none", CipherHash: "0123456789ab", ExtensionHash: "000000000000", Ciphers: many})
	a.Add(Observation{Time: now, Action: "allow"}) // no TLS: in none of them
	rep := a.Query(time.Minute, time.Minute, 5)
	want := map[string]string{TLSVersions: "TLS 1.3:3 TLS 1.2:1", ALPNs: "h2:3 none:1", CipherHashes: "8daaf6152771:3 0123456789ab:1",
		ExtensionHashes: "e5627efa2ab1:3 000000000000:1", CipherSuites: fmt.Sprintf("other:%d TLS_AES_128_GCM_SHA256:3 TLS_AES_256_GCM_SHA384:3", maxCiphers)}
	for dim, w := range want {
		var got []string
		for _, kv := range rep.Top[dim] {
			got = append(got, fmt.Sprintf("%s:%d", kv.Key, kv.Count))
		}
		if strings.Join(got, " ") != w {
			t.Errorf("%s: %v, want %s", dim, got, w)
		}
	}
}
