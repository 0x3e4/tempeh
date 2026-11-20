package feed

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func prefixes(t *testing.T, data string, f Format) []string {
	t.Helper()
	p, err := ParseFormat([]byte(data), f)
	if err != nil {
		t.Fatalf("%+v: %v", f, err)
	}
	out := make([]string, len(p))
	for i, x := range p {
		out[i] = x.String()
	}
	return out
}

func TestValue(t *testing.T) {
	for v, want := range map[string]string{
		"192.0.2.1":                     "192.0.2.1/32",
		" 192.0.2.0/24 ":                "192.0.2.0/24",
		"192.0.2.1:443":                 "192.0.2.1/32",
		"[2001:db8::1]:8443":            "2001:db8::1/128",
		"2001:db8::/32":                 "2001:db8::/32",
		"::ffff:192.0.2.9":              "192.0.2.9/32",
		`"198.51.100.7"`:                "198.51.100.7/32",
		"http://203.0.113.5:8080/x.sh":  "203.0.113.5/32",
		"https://[2001:db8::5]/payload": "2001:db8::5/128",
		"http://malware.example.com/a":  "",
		"evil.example.com:443":          "",
		"":                              "",
		"not an address":                "",
	} {
		p, ok := Value(v)
		if got := map[bool]string{true: p.String(), false: ""}[ok]; got != want {
			t.Errorf("Value(%q) = %q, want %q", v, got, want)
		}
	}
}

// abuse.ch's CSV: comments first, the header among them, quoted fields;
// only the rows where says, the address with its port.
func TestCSV(t *testing.T) {
	// As abuse.ch writes it: a banner, the header in a comment, every value
	// quoted and the fields apart by ", " (CRLF, as some copies have it).
	threatfox := strings.Join([]string{
		"################################################################",
		"# ThreatFox IOCs: recent                                       #",
		"################################################################",
		"#",
		`# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"`,
		`"2026-11-19 07:00:00", "1", "192.0.2.10:443", "ip:port", "botnet_cc", "win.foo", "None", "Foo", "", "100", "False", "None", "tag", "0", "r"`,
		`"2026-11-19 07:01:00", "2", "evil.example.com", "domain", "botnet_cc", "win.foo", "None", "Foo", "", "75", "False", "None", "tag", "0", "r"`,
		`"2026-11-19 07:02:00", "3", "[2001:db8::10]:8080", "ip:port", "payload_delivery", "elf.bar", "None", "Bar", "", "50", "False", "None", "None", "0", "r"`,
		`"2026-11-19 07:03:00", "4", "http://198.51.100.3/x", "url", "payload_delivery", "elf.bar", "None", "Bar", "", "100", "False", "None", "None", "0", "r"`,
	}, "\r\n") + "\r\n"
	got := prefixes(t, threatfox, Format{Kind: "csv", Column: "ioc_value", Where: map[string]string{"ioc_type": "IP:PORT"}})
	if strings.Join(got, " ") != "192.0.2.10/32 2001:db8::10/128" {
		t.Errorf("ThreatFox: %v", got)
	}
	// URLhaus: the header an unquoted comment, every value quoted, the
	// address only as the host of url.
	urlhaus := strings.Join([]string{
		"################################################################",
		"# abuse.ch URLhaus Database Dump (CSV)                         #",
		"#",
		"# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
		`"2773689","2026-11-19 16:35:08","http://203.0.113.9:55887/Mozi.m","online","2026-11-19 16:35:08","malware_download","elf,Mozi","https://urlhaus.abuse.ch/url/2773689/","r"`,
		`"2773690","2026-11-19 16:36:00","http://bad.example.com/a","online","2026-11-19 16:36:00","malware_download","None","https://urlhaus.abuse.ch/url/2773690/","r"`,
		`"2773691","2026-11-18 10:00:00","http://192.0.2.77/i","offline","","malware_download","None","https://urlhaus.abuse.ch/url/2773691/","r"`,
	}, "\n") + "\n"
	if got := prefixes(t, urlhaus, Format{Kind: "csv", Column: "url"}); strings.Join(got, " ") != "203.0.113.9/32 192.0.2.77/32" {
		t.Errorf("URLhaus: %v", got)
	}
	if got := prefixes(t, urlhaus, Format{Kind: "csv", Column: "url", Where: map[string]string{"url_status": "online"}}); strings.Join(got, " ") != "203.0.113.9/32" {
		t.Errorf("URLhaus online: %v", got)
	}
	// By number, without a header.
	if got := prefixes(t, "x,192.0.2.1\ny,192.0.2.2\n", Format{Kind: "csv", Column: "2"}); len(got) != 2 {
		t.Errorf("by number: %v", got)
	}
	for name, c := range map[string]struct {
		data string
		f    Format
		err  string
	}{
		"no such column":  {"a,b\n1,2\n", Format{Kind: "csv", Column: "ip"}, "no header names"},
		"only domains":    {"ioc\nevil.example.com\n", Format{Kind: "csv", Column: "ioc"}, "domains, perhaps"},
		"everyone":        {"ip\n0.0.0.0/1\n", Format{Kind: "csv", Column: "ip"}, "wider than"},
		"where's missing": {"ip\n192.0.2.1\n", Format{Kind: "csv", Column: "ip", Where: map[string]string{"type": "x"}}, "no header names"},
	} {
		if _, err := ParseFormat([]byte(c.data), c.f); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// JSON: an array of objects (Feodo Tracker), or one under items, with a
// field inside another.
func TestJSON(t *testing.T) {
	feodo := `[{"ip_address":"192.0.2.20","port":443,"status":"online"},{"ip_address":"192.0.2.21","port":8080,"status":"offline"}]`
	if got := prefixes(t, feodo, Format{Kind: "json", Column: "ip_address", Where: map[string]string{"status": "online"}}); strings.Join(got, " ") != "192.0.2.20/32" {
		t.Errorf("Feodo: %v", got)
	}
	nested := `{"query_status":"ok","data":[{"ioc":{"value":"198.51.100.40:443"},"port":443},{"ioc":{"value":"bad.example"}}]}`
	if got := prefixes(t, nested, Format{Kind: "json", Column: "ioc.value", Items: "data", Where: map[string]string{"port": "443"}}); strings.Join(got, " ") != "198.51.100.40/32" {
		t.Errorf("nested: %v", got)
	}
	for name, data := range map[string]string{"not JSON": "{", "no array": `{"a":1}`, "cut off": `[{"ip":"192.0.2.1"},`,
		"only domains": `[{"ip":"evil.example.com"}]`, "no such field": `[{"addr":"192.0.2.1"}]`} {
		if _, err := ParseFormat([]byte(data), Format{Kind: "json", Column: "ip"}); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	if _, err := ParseFormat([]byte(`{"a":[1,2],"other":{}}`), Format{Kind: "json", Column: "ip", Items: "data"}); err == nil {
		t.Error("items that are not there passed")
	}
	// An empty array, or one where keeps nothing of, is an empty list.
	for _, data := range []string{`[]`, `{"data":[]}`, `[{"ip":"192.0.2.1","kind":"other"}]`} {
		f := Format{Kind: "json", Column: "ip", Where: map[string]string{"kind": "c2"}}
		if strings.HasPrefix(data, "{") {
			f.Items = "data"
		}
		if got, err := ParseFormat([]byte(data), f); err != nil || len(got) != 0 {
			t.Errorf("empty %s: %v %v", data, got, err)
		}
	}
	// Numbers compare as the list writes them, also large ones; members
	// before items are skipped however large they are.
	big := `{"meta":{"note":"` + strings.Repeat("x", 1<<16) + `","n":[1,2,3]},"data":[{"ip":"192.0.2.30","asn":1000000},{"ip":"192.0.2.31","asn":64500}]}`
	if got := prefixes(t, big, Format{Kind: "json", Column: "ip", Items: "data", Where: map[string]string{"asn": "1000000"}}); strings.Join(got, " ") != "192.0.2.30/32" {
		t.Errorf("a large number: %v", got)
	}
}

// A JSON list is read one object at a time: many objects cost about the
// list's size, not many times it.
func TestJSONStream(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := range 100000 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"ip":"` + netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String() + `","note":"some text that is not kept"}`)
	}
	b.WriteString("]")
	data := []byte(b.String())
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := ParseFormat(data, Format{Kind: "json", Column: "ip"})
	runtime.ReadMemStats(&after)
	if err != nil || len(got) != 100000 {
		t.Fatalf("%d entries, %v", len(got), err)
	}
	// Decoding all of it into one value took some ten times the list's size.
	if grown := after.HeapAlloc - min(after.HeapAlloc, before.HeapAlloc); grown > 6*uint64(len(data)) {
		t.Errorf("parsing %d KiB grew the heap by %d KiB", len(data)>>10, grown>>10)
	}
}

// CSV: the header after a banner and rows before it, a quoted field over
// two lines, rows where keeps nothing of, and a column that holds no
// addresses.
func TestCSVShapes(t *testing.T) {
	data := "Report of the day\n# a banner\nip,kind,note\n192.0.2.1,c2,\"two\nlines\"\n192.0.2.2,scanner,x\n"
	if got := prefixes(t, data, Format{Kind: "csv", Column: "ip", Where: map[string]string{"kind": "c2"}}); strings.Join(got, " ") != "192.0.2.1/32" {
		t.Errorf("shapes: %v", got)
	}
	if got, err := ParseFormat([]byte("ip,kind\n192.0.2.2,scanner\n"), Format{Kind: "csv", Column: "ip", Where: map[string]string{"kind": "c2"}}); err != nil || len(got) != 0 {
		t.Errorf("none kept: %v %v", got, err)
	}
	if got, err := ParseFormat([]byte("# ip,kind\n"), Format{Kind: "csv", Column: "ip"}); err != nil || len(got) != 0 {
		t.Errorf("a header alone: %v %v", got, err)
	}
	if _, err := ParseFormat([]byte("ip,kind\nevil.example.com,c2\n"), Format{Kind: "csv", Column: "ip"}); err == nil {
		t.Error("a column of domains passed")
	}
	if _, err := ParseFormat([]byte(""), Format{Kind: "csv", Column: "2"}); err == nil {
		t.Error("nothing, by column number, passed")
	}
}

// A key in the path goes there and nowhere else: not in a header, and a
// redirect to another host is refused.
func TestKeyInPath(t *testing.T) {
	var gotPath, gotHeader atomic.Value
	gotPath.Store("")
	gotHeader.Store("")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "away.abuse.ch" {
			http.Redirect(w, r, "https://elsewhere.example.com/l", http.StatusFound)
			return
		}
		gotPath.Store(r.URL.Path)
		gotHeader.Store(r.Header.Get("Auth-Key"))
		io.WriteString(w, `# "ioc_value","ioc_type"`+"\n"+`"192.0.2.30:443","ip:port"`+"\n")
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	rule := &KeyRule{Header: "Auth-Key", InPath: true, Hosts: []string{"abuse.ch"}, Env: "TEMPEH_ABUSECH_KEY"}
	src := Source{Name: "threatfox", URL: "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv", Key: "abusech", Rule: rule,
		Format: "csv", Column: "ioc_value", Where: map[string]string{"ioc_type": "ip:port"}}
	if err := src.Check(); err != nil {
		t.Fatal(err)
	}
	s := New([]Source{src}, time.Hour, "", nil)
	s.client.Transport = tr
	key := ""
	s.Secret = func(name string) string {
		if name == "abusech" {
			return key
		}
		return ""
	}
	s.Refresh(context.Background())
	if e := s.Status()[0].Error; !strings.Contains(e, "TEMPEH_ABUSECH_KEY") {
		t.Fatalf("no key yet: %q", e)
	}
	key = "k/1 2"
	s.Refresh(context.Background())
	if len(s.Match(netip.MustParseAddr("192.0.2.30"))) != 1 || gotPath.Load() != "/v2/files/exports/k/1 2/recent.csv" || gotHeader.Load() != "" {
		t.Fatalf("fetched %q, header %q: %+v", gotPath.Load(), gotHeader.Load(), s.Status())
	}
	if e := s.Status()[0].Error; e != "" || strings.Contains(s.Sources()[0].URL, "k/1") {
		t.Fatalf("status %q, url %s", e, s.Sources()[0].URL)
	}
	away := src
	away.Name, away.URL = "away", "https://away.abuse.ch/{key}/l"
	a := New([]Source{away}, time.Hour, "", nil)
	a.client.Transport = tr
	a.Secret = s.Secret
	a.Refresh(context.Background())
	if e := a.Status()[0].Error; !strings.Contains(e, "with the key: refused") || strings.Contains(e, "k/1") {
		t.Errorf("redirect elsewhere: %q", e)
	}
}
