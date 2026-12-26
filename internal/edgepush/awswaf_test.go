package edgepush

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

const (
	awsKeyID   = "AKIAIOSFODNN7EXAMPLE"      // as in AWS's docs
	awsTempID  = "ASIA" + "IOSFODNN7EXAMPLE" // a temporary one; in two parts, as secret scanners take it for real
	awsSecret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	awsSession = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGd"
	awsNumber  = "123456789012"
	uuid4      = "a1b2c3d4-5678-90ab-cdef-111111111111"
	uuid6      = "a1b2c3d4-5678-90ab-cdef-666666666666"
	setV4      = "tempeh-v4/" + uuid4
	setV6      = "Tempeh_v6/" + uuid6
	arnV4      = "arn:aws:wafv2:us-east-1:" + awsNumber + ":global/ipset/" + setV4
	arnV6      = "arn:aws:wafv2:us-east-1:" + awsNumber + ":global/ipset/" + setV6
	awsAccount = "aws:us-east-1:" + awsNumber + ":global"
)

// Signature Version 4 as AWS's own test suite and docs have it.
func TestSignV4(t *testing.T) {
	const suite = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		method, body, typ, session, service string
		signed, want                        string
	}{
		"get-vanilla":                {method: "GET", service: "service", signed: "host;x-amz-date", want: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		"post-vanilla":               {method: "POST", service: "service", signed: "host;x-amz-date", want: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		"post-x-www-form-urlencoded": {method: "POST", service: "service", body: "Param1=value1", typ: "application/x-www-form-urlencoded", signed: "content-type;host;x-amz-date", want: "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"},
		"post-sts-header-before": {method: "POST", service: "service", signed: "host;x-amz-date;x-amz-security-token",
			session: "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==",
			want:    "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"},
	} {
		r, _ := http.NewRequest(c.method, "https://example.amazonaws.com/", nil)
		if c.typ != "" {
			r.Header.Set("Content-Type", c.typ)
		}
		r.Header.Set("User-Agent", "tempeh") // not signed: a proxy may change it
		r.Header.Set("Accept", "application/json")
		signV4(r, []byte(c.body), awsKey{id: "AKIDEXAMPLE", secret: suite, session: c.session}, "us-east-1", c.service, at.In(time.FixedZone("", 7200)))
		want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=" + c.signed + ", Signature=" + c.want
		if got := r.Header.Get("Authorization"); got != want {
			t.Errorf("%s:\n%s, want\n%s", name, got, want)
		}
		if r.Header.Get("X-Amz-Date") != "20150830T123600Z" || r.Header.Get("X-Amz-Security-Token") != c.session {
			t.Errorf("%s: %v", name, r.Header)
		}
	}
}

func TestReadAWSCredentials(t *testing.T) {
	key := "aws_access_key_id = " + awsKeyID + "\naws_secret_access_key = " + awsSecret + "\n"
	temporary := "aws_access_key_id=" + awsTempID + "\naws_secret_access_key=" + awsSecret + "\naws_session_token=" + awsSession + "\n"
	long := awsKeyID + " " + awsSecret
	for text, want := range map[string]string{
		"[default]\n" + key: long,
		"\ufeff# tempeh's\r\n[default]\r\n; x\r\n\r\n" + strings.ReplaceAll(key, "\n", "\r\n") + "region = us-east-1\r\n": long,
		key:                       long,
		"[tempeh]\n" + key:        long,
		"[default]\n" + temporary: awsTempID + " " + awsSecret + " " + awsSession,
		"[other]\n" + temporary + "[default]\n" + key: long,
		"[empty]\n[ tempeh ]\n" + key:                 long,
	} {
		if got, err := ReadAWSCredentials(text); err != nil || got != want {
			t.Errorf("%q: %q, %v", text, got, err)
		}
	}
	for text, want := range map[string]string{
		"":              "aws_access_key_id",
		"[default]\n":   "aws_access_key_id",
		awsKeyID + "\n": "line 1",
		"[default]\naws_access_key_id = " + awsKeyID + "\n":                                  "aws_secret_access_key",
		"[default]\n" + strings.Replace(key, awsKeyID, "me@example.com", 1):                  "aws_access_key_id",
		"[default]\n" + strings.Replace(key, awsSecret, "s3cret", 1):                         "aws_secret_access_key",
		"[default]\n" + strings.Replace(key, awsSecret, awsSecret+" "+awsSecret, 1):          "aws_secret_access_key",
		"[a]\n" + key + "[b]\n" + key:                                                        "[default]",
		"[default]\naws_access_key_id=" + awsTempID + "\naws_secret_access_key=" + awsSecret: "aws_session_token",
		"[default]\n" + key + "aws_session_token = two words":                                "aws_session_token",
		"[default]\nrole_arn = arn:aws:iam::123456789012:role/x\nsource_profile = y\n":       "gets no key",
		"[default]\ncredential_process = /bin/key\n":                                         "gets no key",
	} {
		got, err := ReadAWSCredentials(text)
		if err == nil || got != "" || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %q, %v; want %q", text, got, err, want)
		} else if strings.Contains(err.Error(), awsSecret) || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), awsKeyID) {
			t.Errorf("the key is in the error: %v", err)
		}
	}
}

func TestAWSSets(t *testing.T) {
	for _, c := range []struct{ v4, v6, account, id string }{
		{arnV4, "", awsAccount, setV4},
		{arnV4, arnV6, awsAccount, setV4 + "," + setV6},
		{"arn:aws:wafv2:eu-central-1:123456789012:regional/ipset/tempeh/" + uuid4, "", "aws:eu-central-1:123456789012:regional", "tempeh/" + uuid4},
		{"arn:aws-us-gov:wafv2:us-gov-west-1:123456789012:regional/ipset/tempeh/" + uuid4, "", "aws-us-gov:us-gov-west-1:123456789012:regional", "tempeh/" + uuid4},
	} {
		account, id, err := AWSSets(c.v4, c.v6)
		if err != nil || account != c.account || id != c.id {
			t.Errorf("%s, %s: %s, %s, %v", c.v4, c.v6, account, id, err)
		}
	}
	for want, c := range map[string][2]string{
		"ipv4_set is missing":               {"", ""},
		"ipv4_set is missing (":             {"", arnV6},
		`ipv4_set: "tempeh-v4"`:             {"tempeh-v4", ""},
		`ipv6_set: "x"`:                     {arnV4, "x"},
		"names the same set as ipv4_set":    {arnV4, arnV4},
		"of another account, region":        {arnV4, strings.Replace(arnV6, awsNumber, "210987654321", 1)},
		"another account, region or scope":  {arnV4, strings.Replace(arnV6, "global", "regional", 1)},
		"are in us-east-1":                  {strings.Replace(arnV4, "us-east-1", "eu-west-1", 1), ""},
		`ipv4_set: "arn:aws:wafv2:us-e@ex`:  {strings.Replace(arnV4, "us-east-1", "us-e@example.com/", 1), ""},
		`ipv4_set: "arn:aws:wafv2:example.`: {strings.Replace(arnV4, "us-east-1", "example.com", 1), ""},
		`ipv4_set: "arn:aws-xy:wafv2`:       {strings.Replace(arnV4, "arn:aws:", "arn:aws-xy:", 1), ""},
		`/webacl/`:                          {strings.Replace(arnV4, "/ipset/", "/webacl/", 1), ""},
		`ipv4_set: "arn:aws:wafv2:us-east-1:123456789012:global/ipset/a,b`: {strings.Replace(arnV4, "tempeh-v4", "a,b", 1), ""},
	} {
		if account, id, err := AWSSets(c[0], c[1]); err == nil || account+id != "" || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %s %s, %v; want %q", c, account, id, err, want)
		}
	}
}

// fakeSet is an IP set.
type fakeSet struct {
	version, about string
	addresses      []string
	lock           int
}

// fakeAWS is the part of AWS WAF's API tempeh asks, and of STS's.
type fakeAWS struct {
	*httptest.Server
	mu     sync.Mutex
	sets   map[string]*fakeSet // by name/id
	gets   int
	asked  []string // the changes: "tempeh-v4 +2 -1"
	whose  string   // the account of the key; "": STS does not answer
	sts    int      // how often that was asked
	scope  string
	region string
	answer func(w http.ResponseWriter, r *http.Request, op string) bool
}

func (f *fakeAWS) on() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, s := range f.sets {
		out = append(out, s.addresses...)
	}
	slices.Sort(out)
	return out
}

func (f *fakeAWS) changes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.asked
	f.asked = nil
	return out
}

func (s *fakeSet) token() string { return fmt.Sprintf("a1b2c3d4-5678-90ab-cdef-%012d", s.lock) }

func awsNo(w http.ResponseWriter, status int, typ, message string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"__type": typ, "Message": message})
}

// signed reports whether the request is signed with the key, for the service.
func (f *fakeAWS) signed(r *http.Request, body []byte, service string) bool {
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil || time.Since(at).Abs() > time.Minute {
		return false
	}
	again, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.Path, nil)
	for _, h := range []string{"Content-Type", "X-Amz-Target"} {
		if v := r.Header.Get(h); v != "" {
			again.Header.Set(h, v)
		}
	}
	signV4(again, body, awsKey{id: awsKeyID, secret: awsSecret}, f.region, service, at)
	return again.Header.Get("Authorization") == r.Header.Get("Authorization")
}

func newAWS(t *testing.T, addresses ...string) (*fakeAWS, *Client, List) {
	f := &fakeAWS{whose: awsNumber, scope: "CLOUDFRONT", region: "us-east-1", sets: map[string]*fakeSet{
		setV4: {version: "IPV4", addresses: []string{}, lock: 100},
		setV6: {version: "IPV6", addresses: []string{}, lock: 600},
	}}
	for _, a := range addresses {
		if strings.Contains(a, ":") {
			f.sets[setV6].addresses = append(f.sets[setV6].addresses, a)
		} else {
			f.sets[setV4].addresses = append(f.sets[setV4].addresses, a)
		}
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AWSWAF_20190729.")
		if op == "" {
			op = "GetCallerIdentity"
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if f.answer != nil && f.answer(w, r, op) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if op == "GetCallerIdentity" {
			if f.sts++; f.whose == "" || !f.signed(r, body, "sts") || string(body) != "Action=GetCallerIdentity&Version=2011-06-15" {
				w.WriteHeader(403)
				io.WriteString(w, `{"Error":{"Code":"AccessDenied"}}`)
				return
			}
			fmt.Fprintf(w, `{"GetCallerIdentityResponse":{"GetCallerIdentityResult":{"Account":"%s","Arn":"arn:aws:iam::%s:user/tempeh","UserId":"AIDA"},"ResponseMetadata":{"RequestId":"x"}}}`, f.whose, f.whose)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" || !f.signed(r, body, "wafv2") {
			awsNo(w, 403, "com.amazon.coral.service#UnrecognizedClientException", "The security token included in the request is invalid.")
			return
		}
		var q struct {
			Name, Scope, Id, Description, LockToken string
			Addresses                               *[]string
		}
		json.Unmarshal(body, &q)
		s := f.sets[q.Name+"/"+q.Id]
		if s == nil || q.Scope != f.scope || f.whose != awsNumber {
			awsNo(w, 400, "WAFNonexistentItemException", "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")
			return
		}
		switch op {
		case "GetIPSet":
			f.gets++
			out := map[string]any{"Name": q.Name, "Id": q.Id, "ARN": "arn", "IPAddressVersion": s.version, "Addresses": s.addresses}
			if s.about != "" {
				out["Description"] = s.about
			}
			json.NewEncoder(w).Encode(map[string]any{"IPSet": out, "LockToken": s.token()})
		case "UpdateIPSet":
			if q.LockToken != s.token() {
				awsNo(w, 400, "WAFOptimisticLockException", "AWS WAF couldn’t save your changes because someone changed the resource after you started to edit it.")
				return
			}
			if q.Addresses == nil {
				awsNo(w, 400, "ValidationException", "Value null at 'addresses'")
				return
			}
			plus, minus := 0, 0
			for _, a := range *q.Addresses {
				if slices.Contains(s.addresses, a) {
					continue
				}
				p, err := netip.ParsePrefix(a)
				if err != nil || p.Addr().Is4() != (s.version == "IPV4") || p.Bits() == 0 {
					awsNo(w, 400, "WAFInvalidParameterException", "Error reason: The parameter contains formatting that is not valid., field: IP_ADDRESS, parameter: "+a)
					return
				}
				plus++
			}
			for _, a := range s.addresses {
				if !slices.Contains(*q.Addresses, a) {
					minus++
				}
			}
			s.addresses, s.about = *q.Addresses, q.Description // left out, it is gone
			s.lock++
			f.asked = append(f.asked, fmt.Sprintf("%s +%d -%d", q.Name, plus, minus))
			json.NewEncoder(w).Encode(map[string]any{"NextLockToken": s.token()})
		default:
			awsNo(w, 404, "UnknownOperationException", "")
		}
	}))
	t.Cleanup(f.Close)
	c := NewClient(nil)
	c.base, c.rest = f.URL, 0
	return f, c, List{CDN: AWSWAF, Account: awsAccount, ID: setV4 + "," + setV6, Token: awsKeyID + " " + awsSecret}
}

func wantAWS(t *testing.T, f *fakeAWS, w *worker, want ...string) {
	t.Helper()
	if got := f.on(); !slices.Equal(got, want) {
		t.Fatalf("in the sets %q, want %q\n%s", got, want, w.log)
	}
}

func TestAWSRead(t *testing.T) {
	f, c, l := newAWS(t, "8.8.8.8/32", "8.8.4.0/24", "2620:fe::/48", "2620:00fe:0000:0000:0000:0000:0000:00fe/128")
	f.sets[setV4].about, f.sets[setV6].about = awsMark("0a0a0a0a"), "ours"
	got, err := c.Read(context.Background(), l, nil)
	if err != nil || got.Name != "tempeh-v4 + Tempeh_v6" || got.Unfit != "" || got.Foreign != 0 || f.gets != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	var on []string
	for _, e := range got.Entries {
		on = append(on, e.Of+" "+e.set+" "+e.ID+" "+e.Prefix.String())
		if !e.Until.IsZero() || e.ended(t0.Add(1e6*time.Hour)) {
			t.Fatalf("AWS does not say when it ends: %+v", e)
		}
	}
	want := []string{"0a0a0a0a " + setV4 + " " + setV4 + " 8.8.4.0/24 8.8.4.0/24", "0a0a0a0a " + setV4 + " " + setV4 + " 8.8.8.8/32 8.8.8.8/32",
		" " + setV6 + " " + setV6 + " 2620:fe::/48 2620:fe::/48", " " + setV6 + " " + setV6 + " 2620:fe::fe/128 2620:fe::fe/128"}
	if !slices.Equal(on, want) {
		t.Fatalf("%q, want %q", on, want)
	}
	// One that is no address is someone else's, and stays.
	f.sets[setV4].addresses = append(f.sets[setV4].addresses, "example.com")
	if got, err = c.Read(context.Background(), l, nil); err != nil || got.Foreign != 1 || got.Example != "example.com" || len(got.Entries) != 4 {
		t.Fatalf("%+v, %v", got, err)
	}
	// One set alone.
	l.ID = setV4
	if got, err = c.Read(context.Background(), l, nil); err != nil || got.Name != "tempeh-v4" || len(got.Entries) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	// Called before every set.
	n := 0
	l.ID = setV4 + "," + setV6
	if _, err = c.Read(context.Background(), l, func() error { n++; return nil }); err != nil || n != 2 {
		t.Fatalf("%d, %v", n, err)
	}
	if _, err = c.Read(context.Background(), l, func() error { return errLost }); err != errLost {
		t.Fatal(err)
	}
	// Those for load balancers are asked for as such.
	f.scope = "REGIONAL"
	l.Account = strings.Replace(l.Account, "global", "regional", 1)
	if got, err = c.Read(context.Background(), l, nil); err != nil || len(got.Entries) != 4 {
		t.Fatalf("%+v, %v", got, err)
	}
	// With no lock no change could be made to what was read.
	f.answer = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		io.WriteString(w, `{"IPSet":{"IPAddressVersion":"IPV4","Addresses":["8.8.8.8/32"]}}`)
		return true
	}
	if got, err = c.Read(context.Background(), l, nil); err == nil || got != nil {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestAWSMark(t *testing.T) {
	m := awsMark("0a1b2c3d")
	// What AWS takes as a description.
	for _, r := range m {
		if !strings.ContainsRune("+=:#@/-,. _", r) && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			t.Errorf("%q has %q", m, r)
		}
	}
	if len(m) > 256 {
		t.Error("too long")
	}
	for s, want := range map[string]string{m: "0a1b2c3d", "tempeh 0a1b2c3d": "0a1b2c3d", "": "", "tempeh": "", "for tempeh 0a1b2c3d": "", "tempeh 0a1b2c3dd": "", "tempeh office addresses": "", "Tempeh 0a1b2c3d": ""} {
		if got := awsOwner(s); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}

func TestAWSUnfit(t *testing.T) {
	f, c, l := newAWS(t, "8.8.8.8/32")
	// Its name has to say so: that is what a person names it by.
	f.sets["allowed/"+uuid6] = &fakeSet{version: "IPV6", about: "whom tempeh lets in", addresses: []string{"2620:fe::/48"}}
	for want, id := range map[string]string{
		"does not say that it is for tempeh, allowed":  setV4 + ",allowed/" + uuid6,
		"ipv4_set takes a set for IPv4, and Tempeh_v6": setV6 + "," + setV4,
		"ipv6_set takes a set for IPv6, and tempeh-v4": setV4 + "," + setV4,
	} {
		l.ID = id
		// What is on it is read all the same: it may have to go.
		if got, err := c.Read(context.Background(), l, nil); err != nil || !strings.Contains(got.Unfit, want) || len(got.Entries) == 0 {
			t.Errorf("%s: %+v, %v", want, got, err)
		}
	}
}

// seen is l with what is in its sets now.
func seen(t *testing.T, c *Client, l List) List {
	t.Helper()
	got, err := c.Read(context.Background(), l, nil)
	if err != nil {
		t.Fatal(err)
	}
	l.sets = got.sets
	return l
}

func TestAWSWrite(t *testing.T) {
	f, c, l := newAWS(t, "8.8.8.8/32", "8.8.4.0/24")
	ctx := context.Background()
	entries := func(ss ...string) (out []Listed) {
		for _, s := range ss {
			out = append(out, Listed{Prefix: netip.MustParsePrefix(s), Mark: Mark{Of: testID, Ban: "0123456789ab"}})
		}
		return out
	}
	l = seen(t, c, l)
	if got, err := c.Add(ctx, l, entries("9.9.9.9/32", "9.9.8.0/24", "2620:fe::fe/128", "2620:fe::/48")); err != nil || got != (Carried{Done: true}) {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, want := f.on(), []string{"2620:fe::/48", "2620:fe::fe/128", "8.8.4.0/24", "8.8.8.8/32", "9.9.8.0/24", "9.9.9.9/32"}; !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
	if a, b := f.sets[setV4].about, f.sets[setV6].about; a != awsMark(testID) || b != a {
		t.Fatalf("marked %q, %q", a, b)
	}
	// It goes on from what it wrote, with no reading in between, and leaves
	// the set alone that nothing changes in.
	f.changes()
	if got, err := c.Remove(ctx, l, []string{setV4 + " 8.8.8.8/32", setV4 + " 9.9.8.0/24", setV4 + " 1.1.1.1/32", setV6 + " 9.9.9.9/32"}); err != nil || !got.Done || f.gets != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	if got := f.changes(); !slices.Equal(got, []string{"tempeh-v4 +0 -2"}) || f.sets[setV4].about != awsMark(testID) {
		t.Fatalf("%q, marked %q", got, f.sets[setV4].about)
	}
	// Whoever's description it is stays when addresses only go.
	f.sets[setV4].about = "written by terraform"
	l = seen(t, c, l)
	if _, err := c.Remove(ctx, l, []string{setV4 + " 8.8.4.0/24", setV4 + " 9.9.9.9/32"}); err != nil || f.sets[setV4].about != "written by terraform" || len(f.sets[setV4].addresses) != 0 {
		t.Fatalf("%v, %+v", err, f.sets[setV4])
	}
	// What is in it that tempeh cannot read as an address is written back.
	f.sets[setV4].addresses = []string{"8.8.8.8/32", "odd"}
	l = seen(t, c, l)
	if _, err := c.Add(ctx, l, entries("9.9.9.8/32")); err != nil || !slices.Equal(f.sets[setV4].addresses, []string{"8.8.8.8/32", "9.9.9.8/32", "odd"}) {
		t.Fatalf("%v, %q", err, f.sets[setV4].addresses)
	}
	// What someone else changed since is not written over.
	f.sets[setV4].addresses, f.sets[setV4].lock = []string{"192.0.2.1/32"}, 7
	var a *APIError
	if _, err := c.Add(ctx, l, entries("9.9.9.9/32")); !errors.As(err, &a) || !strings.Contains(err.Error(), "tempeh-v4") || !strings.Contains(err.Error(), "someone else changed") || a.Throttled() || a.Full() || a.Refused() {
		t.Fatalf("%v", err)
	}
	if got := f.sets[setV4].addresses; !slices.Equal(got, []string{"192.0.2.1/32"}) {
		t.Fatalf("%q", got)
	}
	// With no set for an address, or none read, nothing is written.
	f.changes()
	one := l
	one.ID, one.sets = setV4, nil
	if _, err := c.Add(ctx, one, entries("9.9.9.9/32")); err == nil {
		t.Fatal("written without a look")
	}
	one = seen(t, c, one)
	if _, err := c.Add(ctx, one, entries("9.9.9.9/32", "2620:fe::fe/128")); err == nil || len(f.changes()) != 0 {
		t.Fatalf("an IPv6 address for a list without a set for it: %v", err)
	}
	// An answer that is not the API's leaves it to the next look.
	for _, body := range []string{`{}`, `<html>`} {
		l = seen(t, c, l)
		f.answer = func(w http.ResponseWriter, _ *http.Request, op string) bool {
			if op != "UpdateIPSet" {
				return false
			}
			io.WriteString(w, body)
			return true
		}
		if got, err := c.Add(ctx, l, entries("9.9.9.9/32")); got.Done || body == `{}` && err != nil || errors.As(err, &a) {
			t.Fatalf("%s: %+v, %v", body, got, err)
		}
		f.answer = nil
	}
	if done, err := c.Operation(ctx, l, "x"); !done || err != nil {
		t.Fatal(done, err)
	}
}

// A set holds ten thousand, and tempeh asks for no more.
func TestAWSFull(t *testing.T) {
	f, c, l := newAWS(t)
	for i := range awsRoom - 1 {
		f.sets[setV4].addresses = append(f.sets[setV4].addresses, fmt.Sprintf("8.%d.%d.%d/32", i>>16, i>>8&255, i&255))
	}
	l = seen(t, c, l)
	add := func(ip string) error {
		_, err := c.Add(context.Background(), l, []Listed{{Prefix: netip.MustParsePrefix(ip)}})
		return err
	}
	if err := add("9.9.9.9/32"); err != nil {
		t.Fatal(err)
	}
	f.changes()
	var a *APIError
	if err := add("9.9.9.8/32"); !errors.As(err, &a) || !a.Full() || a.Status >= 500 || !strings.Contains(err.Error(), "edge_push.max_entries") || len(f.changes()) != 0 {
		t.Fatalf("%v", err)
	}
	if err := add("2620:fe::fe/128"); err != nil { // it has a set of its own
		t.Fatal(err)
	}
	// Nor does the one that is full keep an address out of the other.
	got, err := c.Add(context.Background(), l, []Listed{{Prefix: netip.MustParsePrefix("9.9.9.8/32")}, {Prefix: netip.MustParsePrefix("2620:fe::9/128")}})
	if !errors.As(err, &a) || !a.Full() || got != (Carried{Part: true}) || len(f.sets[setV6].addresses) != 2 {
		t.Fatalf("%+v, %v, %q", got, err, f.sets[setV6].addresses)
	}
	// Should AWS have made room for more, they can be taken off.
	f.sets[setV4].addresses = append(f.sets[setV4].addresses, "9.9.9.8/32", "9.9.9.7/32")
	if _, err := c.Remove(context.Background(), seen(t, c, l), []string{setV4 + " 9.9.9.9/32"}); err != nil || len(f.sets[setV4].addresses) != awsRoom+1 {
		t.Fatalf("%v, %d", err, len(f.sets[setV4].addresses))
	}
}

func TestAWSErrors(t *testing.T) {
	f, c, l := newAWS(t)
	const waf = "com.amazonaws.wafv2#"
	for _, tc := range []struct {
		status                    int
		typ, message              string
		read, edit                string
		throttled, full, refused_ bool
	}{
		{403, "AccessDeniedException", "User: arn:aws:iam::123456789012:user/tempeh is not authorized to perform: wafv2:GetIPSet", "wafv2:GetIPSet", "wafv2:UpdateIPSet", false, false, true},
		{400, "com.amazon.coral.service#AccessDeniedException", "no " + awsSecret, "wafv2:GetIPSet", "wafv2:UpdateIPSet", false, false, true},
		{403, "UnrecognizedClientException", "The security token included in the request is invalid.", "does not know this key", "does not know this key", false, false, true},
		{403, "InvalidSignatureException", "The request signature we calculated does not match " + awsSession, "does not know this key", "does not know this key", false, false, true},
		{403, "ExpiredTokenException", "The security token included in the request is expired", "has expired", "has expired", false, false, true},
		{400, "ThrottlingException", "Rate exceeded", "few requests in a second", "few requests in a second", true, false, false},
		{400, waf + "WAFLimitsExceededException", "8.8.8.8", "answered 400", "no more addresses", false, true, false},
		{400, waf + "WAFInvalidParameterException", "parameter: 8.8.8.8/32", "answered 400: parameter: 8.8.8.8/32", "(WAFInvalidParameterException)", false, false, false},
		{400, "WAFNonexistentItemException", "x", "no such IP set", "is not there any more", false, false, false},
		{500, "WAFInternalErrorException", "x", "answered 500", "answered 500 (WAFInternalErrorException)", false, false, false},
		{503, "", "", "answered 503", "answered 503", false, false, false},
		{302, "", "", "answered 302", "answered 302", false, false, false},
	} {
		for _, inHeader := range []bool{false, true} {
			f.answer = nil
			with := l
			with.Token += " " + awsSession
			with.sets = seen(t, c, l).sets
			asked := 0
			f.answer = func(w http.ResponseWriter, r *http.Request, op string) bool {
				asked++
				w.Header().Set("Location", "https://example.com/")
				if inHeader {
					w.Header().Set("X-Amzn-ErrorType", tc.typ+":http://internal.amazon.com/coral/com.amazon.coral.service/")
					w.WriteHeader(tc.status)
					json.NewEncoder(w).Encode(map[string]string{"message": tc.message})
				} else {
					awsNo(w, tc.status, tc.typ, tc.message)
				}
				return true
			}
			_, rerr := c.Read(context.Background(), with, nil)
			asked = 0
			_, werr := c.Add(context.Background(), with, []Listed{{Prefix: netip.MustParsePrefix("8.8.8.8/32")}})
			var r, w *APIError
			if !errors.As(rerr, &r) || !errors.As(werr, &w) || r.Write || !w.Write {
				t.Fatalf("%s: %v, %v", tc.typ, rerr, werr)
			}
			if want := map[bool]int{true: pageTries, false: 1}[tc.throttled]; asked != want {
				t.Errorf("%s: a change was asked for %d times, want %d", tc.typ, asked, want)
			}
			if !strings.Contains(rerr.Error(), tc.read) || !strings.Contains(werr.Error(), tc.edit) || !strings.Contains(rerr.Error(), "tempeh-v4") {
				t.Errorf("%s: %q, %q; want %q, %q", tc.typ, rerr, werr, tc.read, tc.edit)
			}
			for _, secret := range []string{awsSecret, awsSession} {
				if strings.Contains(rerr.Error()+werr.Error()+w.Detail+r.Detail, secret) {
					t.Errorf("%s: the key is in it: %q, %q", tc.typ, rerr, werr)
				}
			}
			// What AWS says of a signature may show all that was signed.
			if quiet := tc.refused_ && !strings.HasSuffix(tc.typ, "AccessDeniedException"); quiet != (r.Detail == "") && tc.message != "" {
				t.Errorf("%s: %q", tc.typ, r.Detail)
			}
			if strings.Contains(werr.Error(), "8.8.8.8") {
				t.Errorf("%s says too much: %q", tc.typ, werr)
			}
			for _, a := range []*APIError{r, w} {
				if a.Throttled() != tc.throttled || a.Full() != (tc.full && a.Write) || a.Refused() != tc.refused_ || a.Gone || (a.Retry > 0) != tc.throttled {
					t.Errorf("%s: %+v", tc.typ, a)
				}
			}
		}
	}
	// The network's own errors name neither.
	f.Close()
	if _, err := c.Read(context.Background(), l, nil); err == nil || strings.Contains(err.Error(), awsSecret) {
		t.Fatal(err)
	}
}

// AWS takes no request of a server whose clock is wrong, and calls that a
// wrong signature.
func TestAWSClock(t *testing.T) {
	f, c, l := newAWS(t)
	for want, off := range map[string]time.Duration{"clock is 20 minutes fast": -20 * time.Minute, "clock is 2 hours slow": 2*time.Hour + time.Minute, "does not know this key": time.Minute} {
		f.answer = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
			w.Header().Set("Date", time.Now().Add(off).UTC().Format(http.TimeFormat))
			awsNo(w, 403, "InvalidSignatureException", "Signature expired: 20270102T120000Z is now earlier than 20270102T121500Z")
			return true
		}
		if _, err := c.Read(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// A set is gone only if the key is of the account it was in: to any other key
// it is not there either.
func TestAWSGone(t *testing.T) {
	f, c, l := newAWS(t)
	l.ID = setV4
	delete(f.sets, setV4)
	for want, whose := range map[string]string{
		"no such IP set (edge_push": awsNumber,
		"of the account 2109":       "210987654321",
		"no such IP set for this k": "",
	} {
		f.whose = whose
		var a *APIError
		if got, err := c.Read(context.Background(), l, nil); got != nil || !errors.As(err, &a) || a.Gone != (whose == awsNumber) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %+v, %v", whose, a, err)
		}
	}
	// As XML too, which is what STS gives by itself.
	f.answer = func(w http.ResponseWriter, _ *http.Request, op string) bool {
		if op != "GetCallerIdentity" {
			return false
		}
		io.WriteString(w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>x</Arn><Account>"+awsNumber+"</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")
		return true
	}
	var a *APIError
	if _, err := c.Read(context.Background(), l, nil); !errors.As(err, &a) || !a.Gone {
		t.Fatalf("%v", err)
	}
	// The other set is read all the same.
	f.answer, f.whose = nil, awsNumber
	l.ID = setV4 + "," + setV6
	f.sets[setV6].addresses = []string{"2620:fe::/48"}
	if got, err := c.Read(context.Background(), l, nil); err == nil || !strings.Contains(err.Error(), "tempeh-v4") || got == nil || len(got.Entries) != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
}

// Of a set that is gone and one that cannot be read the second is what counts:
// it may hold people.
func TestAWSGoneAndUnread(t *testing.T) {
	f, c, l := newAWS(t)
	delete(f.sets, setV4)
	f.answer = func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if !asks(r, uuid6) {
			return false
		}
		awsNo(w, 403, "AccessDeniedException", "x")
		return true
	}
	var a *APIError
	if got, err := c.Read(context.Background(), l, nil); got != nil || !errors.As(err, &a) || a.Gone || !strings.Contains(err.Error(), "Tempeh_v6") {
		t.Fatalf("%+v, %v", got, err)
	}
}

// A server's error, and too many requests, are asked again about.
func TestAWSAgain(t *testing.T) {
	f, c, l := newAWS(t)
	for _, typ := range []string{"ThrottlingException", "WAFInternalErrorException"} {
		n := 0
		f.answer = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
			if n++; n > 2 {
				return false
			}
			awsNo(w, map[bool]int{true: 400, false: 500}[typ == "ThrottlingException"], typ, "")
			return true
		}
		if _, err := c.Read(context.Background(), l, nil); err != nil || n != 4 {
			t.Errorf("%s: %v after %d", typ, err, n)
		}
	}
	// A change is made again only if it was not made for certain.
	for typ, want := range map[string]int{"ThrottlingException": 3, "WAFInternalErrorException": 1} {
		f.answer, f.sets[setV4].addresses = nil, []string{}
		on := seen(t, c, l)
		n := 0
		f.answer = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
			if n++; n > 2 {
				return false
			}
			awsNo(w, map[bool]int{true: 400, false: 500}[typ == "ThrottlingException"], typ, "")
			return true
		}
		_, err := c.Add(context.Background(), on, []Listed{{Prefix: netip.MustParsePrefix("9.9.9.9/32")}})
		if (err == nil) != (want == 3) || n != want {
			t.Errorf("%s: %v after %d", typ, err, n)
		}
	}
}

// AWS takes one change in a second.
func TestAWSTurn(t *testing.T) {
	_, c, l := newAWS(t)
	c.rest = 50 * time.Millisecond
	l = seen(t, c, l)
	start := time.Now()
	for i := range 2 {
		if _, err := c.Add(context.Background(), l, []Listed{{Prefix: netip.MustParsePrefix(fmt.Sprintf("9.9.9.%d/32", i))}, {Prefix: netip.MustParsePrefix(fmt.Sprintf("2620:fe::%d/128", i))}}); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took < 3*c.rest {
		t.Fatalf("four changes in %s", took)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Add(ctx, l, []Listed{{Prefix: netip.MustParsePrefix("9.9.9.9/32")}}); err == nil {
		t.Fatal("written though it was to stop")
	}
}

func TestAWSHost(t *testing.T) {
	for account, want := range map[string][2]string{
		awsAccount:                                      {"https://wafv2.us-east-1.amazonaws.com/", "https://sts.us-east-1.amazonaws.com/"},
		"aws:eu-central-1:123456789012:regional":        {"https://wafv2.eu-central-1.amazonaws.com/", "https://sts.eu-central-1.amazonaws.com/"},
		"aws-cn:cn-north-1:123456789012:regional":       {"https://wafv2.cn-north-1.amazonaws.com.cn/", "https://sts.cn-north-1.amazonaws.com.cn/"},
		"aws-eusc:eusc-de-east-1:123456789012:regional": {"https://wafv2.eusc-de-east-1.amazonaws.eu/", "https://sts.eusc-de-east-1.amazonaws.eu/"},
	} {
		c := aws{NewClient(nil)}
		l := List{CDN: AWSWAF, Account: account}
		if got := [2]string{c.url(l, "wafv2"), c.url(l, "sts")}; got != want {
			t.Errorf("%s: %q", account, got)
		}
	}
	for l, want := range map[List]string{
		{CDN: AWSWAF, Account: awsAccount}: "cloudfront", {CDN: AWSWAF, Account: "aws:eu-central-1:123456789012:regional"}: "",
		{CDN: AWSWAF}: "", {CDN: Cloudflare}: "cloudflare", {CDN: Fastly}: "fastly", {}: "",
	} {
		if got := l.Proxy(); got != want {
			t.Errorf("%+v: %q, want %q", l, got, want)
		}
	}
}

func awsLists(ids ...string) (out []state.EdgeList) {
	for _, id := range ids {
		out = append(out, state.EdgeList{CDN: AWSWAF, Account: awsAccount, List: id})
	}
	return out
}
