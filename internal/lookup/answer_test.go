package lookup

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/intel"
)

func fieldsOf(t *testing.T, id string) []intel.Field {
	t.Helper()
	p := intel.MustBuiltIn().Provider(id)
	if p == nil || p.Lookup == nil {
		t.Fatalf("no lookup for %s", id)
	}
	return p.Lookup.Fields
}

// Answers as the services write them become typed fields.
func TestReadServices(t *testing.T) {
	abuse := `{"data":{"ipAddress":"203.0.113.7","isPublic":true,"abuseConfidenceScore":87,"countryCode":"NL","usageType":"Data Center/Web Hosting/Transit",
		"isp":"Example","domain":"example.net","isTor":false,"isWhitelisted":false,"totalReports":42,"numDistinctUsers":9,"lastReportedAt":"2026-11-19T10:00:00+00:00"}}`
	a, err := Read(fieldsOf(t, "abuseipdb"), []byte(abuse), "k")
	if err != nil || a.Values["score"] != int64(87) || a.Values["reports"] != int64(42) || a.Values["usage"] != "Data Center/Web Hosting/Transit" ||
		a.Values["tor"] != false || a.Values["whitelisted"] != false || !a.Found || len(a.Misfits) != 0 {
		t.Fatalf("abuseipdb: %+v %v", a, err)
	}
	// The answer Shodan gave for 8.8.8.8.
	idb := `{"cpes":[],"hostnames":["dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["pqc"],"vulns":[]}`
	a, err = Read(fieldsOf(t, "internetdb"), []byte(idb), "")
	if err != nil || !reflect.DeepEqual(a.Values["ports"], []int64{53, 443}) || !reflect.DeepEqual(a.Values["tags"], []string{"pqc"}) || a.Values["vulns"] != int64(0) {
		t.Fatalf("internetdb: %+v %v", a, err)
	}
	ip := `{"ip":"203.0.113.9","is_vpn":true,"is_proxy":false,"is_tor":false,"is_datacenter":true,"is_abuser":false,"is_mobile":false,
		"company":{"name":"Example","type":"hosting"},"asn":{"asn":64500,"org":"Example Hosting"}}`
	a, err = Read(fieldsOf(t, "ipapi"), []byte(ip), "")
	if err != nil || a.Values["vpn"] != true || a.Values["company_type"] != "hosting" || a.Values["asn_org"] != "Example Hosting" {
		t.Fatalf("ipapi: %+v %v", a, err)
	}
}

// Values in another shape than the definition says are misfits, left at
// their zero; an answer with none of the fields is no answer.
func TestReadShapes(t *testing.T) {
	fields := fieldsOf(t, "abuseipdb")
	a, err := Read(fields, []byte(`{"data":{"abuseConfidenceScore":"87","isTor":"false","totalReports":-3,"isWhitelisted":0,"numDistinctUsers":2.5}}`), "")
	if err != nil || a.Values["score"] != int64(0) || a.Values["tor"] != false || a.Values["reports"] != int64(0) || a.Values["reporters"] != int64(0) {
		t.Fatalf("%+v %v", a, err)
	}
	want := []string{"score", "reports", "reporters", "tor", "whitelisted"}
	for _, m := range want {
		found := false
		for _, x := range a.Misfits {
			found = found || x == m
		}
		if !found {
			t.Errorf("%s not a misfit: %v", m, a.Misfits)
		}
	}
	if _, err := Read(fields, []byte(`{"error":"oops"}`), ""); !errors.Is(err, ErrNoFields) {
		t.Errorf("an answer without the fields: %v", err)
	}
	for _, bad := range []string{``, `[1,2]`, `"x"`, `{`} {
		if _, err := Read(fields, []byte(bad), ""); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
	// Strings: control, bidi and zero-width characters go, the length is
	// cut on a character, and one that echoes the key is left empty.
	s := intel.Field{Name: "s", From: "s", Type: "string", MaxLen: 8}
	a, _ = Read([]intel.Field{s}, []byte(`{"s":"ab‮cd​\u0007e fghijk"}`), "")
	if v := a.Values["s"]; v != "abcdefgh" {
		t.Errorf("cleaned: %q", v)
	}
	a, _ = Read([]intel.Field{s}, []byte(`{"s":"ééééé"}`), "")
	if v := a.Values["s"].(string); len(v) > 8 || !strings.HasPrefix("ééééé", v) {
		t.Errorf("cut inside a character: %q", v)
	}
	a, _ = Read([]intel.Field{{Name: "s", From: "s", Type: "string", MaxLen: 64}}, []byte(`{"s":"bad key sekrit-123 here"}`), "sekrit-123")
	if v := a.Values["s"]; v != "" {
		t.Errorf("an echo of the key: %q", v)
	}
	e := intel.Field{Name: "e", From: "e", Type: "string", MaxLen: 16, Enum: []string{"benign", "malicious"}}
	if a, _ := Read([]intel.Field{e}, []byte(`{"e":"MALICIOUS"}`), ""); a.Values["e"] != "malicious" {
		t.Errorf("enum: %+v", a)
	}
	if a, _ := Read([]intel.Field{e}, []byte(`{"e":"weird"}`), ""); a.Values["e"] != "" || len(a.Misfits) != 1 {
		t.Errorf("not in the enum: %+v", a)
	}
}

// Zero is every field at its zero, typed as rules expect it.
func TestZero(t *testing.T) {
	z := Zero(fieldsOf(t, "internetdb"))
	if z.Found || !reflect.DeepEqual(z.Values["tags"], []string{}) || !reflect.DeepEqual(z.Values["ports"], []int64{}) || z.Values["vulns"] != int64(0) {
		t.Fatalf("%+v", z)
	}
}

// Whatever a service answers, Read neither panics nor returns values of
// another type or longer than the definition allows.
func FuzzRead(f *testing.F) {
	for _, s := range []string{`{"data":{"abuseConfidenceScore":87}}`, `{"tags":["a"],"ports":[1],"vulns":[]}`, `{}`, `null`, `{"s":"‮"}`} {
		f.Add([]byte(s), "k")
	}
	fields := append(intel.MustBuiltIn().Provider("abuseipdb").Lookup.Fields, intel.MustBuiltIn().Provider("internetdb").Lookup.Fields...)
	f.Fuzz(func(t *testing.T, body []byte, key string) {
		a, err := Read(fields, body, key)
		if err != nil {
			return
		}
		for _, fl := range fields {
			v := a.Values[fl.Name]
			if reflect.TypeOf(v) != reflect.TypeOf(zeroOf(fl)) {
				t.Fatalf("%s: %T", fl.Name, v)
			}
			if s, ok := v.(string); ok && len(s) > fl.MaxLen {
				t.Fatalf("%s: %d bytes", fl.Name, len(s))
			}
			if l, ok := v.([]string); ok && len(l) > fl.MaxItems {
				t.Fatalf("%s: %d items", fl.Name, len(l))
			}
		}
	})
}
