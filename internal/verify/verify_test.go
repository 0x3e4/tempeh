package verify

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDNS maps PTR and A records; forward records are what the owner of
// the forward zone publishes.
type fakeDNS struct {
	ptr map[string][]string
	a   map[string][]netip.Addr
}

func (f fakeDNS) LookupAddr(_ context.Context, ip string) ([]string, error) {
	if n, ok := f.ptr[ip]; ok {
		return n, nil
	}
	return nil, errors.New("nxdomain")
}

func (f fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f.a[host]; ok {
		return a, nil
	}
	return nil, errors.New("nxdomain")
}

func TestVerify(t *testing.T) {
	ip := netip.MustParseAddr
	dns := fakeDNS{
		ptr: map[string][]string{
			"66.249.66.1":   {"crawl-66-249-66-1.googlebot.com."},
			"34.66.1.2":     {"2.1.66.34.bc.googleusercontent.com."}, // any Compute Engine VM
			"203.0.113.7":   {"crawl-1.googlebot.com.evil.example."},
			"203.0.113.8":   {"evilgooglebot.com."},
			"198.51.100.20": {"crawl-66-249-66-1.googlebot.com."}, // attacker-controlled PTR
		},
		a: map[string][]netip.Addr{
			"crawl-66-249-66-1.googlebot.com":    {ip("66.249.66.1")},
			"2.1.66.34.bc.googleusercontent.com": {ip("34.66.1.2")},
			"crawl-1.googlebot.com.evil.example": {ip("203.0.113.7")},
			"evilgooglebot.com":                  {ip("203.0.113.8")},
		},
	}
	cases := map[string]bool{
		"66.249.66.1":   true,  // real Googlebot
		"34.66.1.2":     false, // cloud VM with Google-managed reverse DNS
		"203.0.113.7":   false, // suffix only in the middle
		"203.0.113.8":   false, // not a subdomain
		"198.51.100.20": false, // PTR claims googlebot.com but forward lookup disagrees
	}
	for addr, want := range cases {
		v := New(100)
		v.resolver = dns
		if got := v.Verify("Googlebot", addr) == Confirmed; got != want {
			t.Errorf("%s: verified = %v, want %v", addr, got, want)
		}
	}
}

// Hosting zones where customers get forward-confirmed reverse records must
// never be accepted as crawler identities.
func TestNoCustomerControlledZones(t *testing.T) {
	hosting := []string{"googleusercontent.com", "amazonaws.com", "cloudapp.net", "azure.com",
		"cloudfront.net", "linodeusercontent.com", "vultrusercontent.com", "your-server.de"}
	for bot, suffixes := range Domains {
		for _, s := range suffixes {
			if !strings.HasPrefix(s, ".") {
				t.Errorf("%s: suffix %q must start with a dot", bot, s)
			}
			for _, h := range hosting {
				if strings.HasSuffix(s, h) {
					t.Errorf("%s: %q is a hosting zone", bot, s)
				}
			}
		}
	}
}

// slowDNS stalls reverse lookups for the attacker's network until the
// caller's timeout, as an attacker-controlled reverse zone can.
type slowDNS struct{ fakeDNS }

func (s slowDNS) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	if strings.HasPrefix(ip, "2001:db8:a:") {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.fakeDNS.LookupAddr(ctx, ip)
}

// Regression: an attacker rotating through addresses of one network must
// not starve verification of the real crawler.
func TestVerifyNotStarved(t *testing.T) {
	ip := netip.MustParseAddr
	v := New(100_000)
	v.timeout = 200 * time.Millisecond
	v.resolver = slowDNS{fakeDNS{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}},
		a:   map[string][]netip.Addr{"crawl-66-249-66-1.googlebot.com": {ip("66.249.66.1")}},
	}}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				// a fresh /64 inside the attacker's /48 every time
				v.Verify("Googlebot", fmt.Sprintf("2001:db8:a:%x::%x", (g*1000+i)%0xffff, i+1))
			}
		}(g)
	}
	time.Sleep(100 * time.Millisecond)
	verified := 0
	for i := 0; i < 20; i++ {
		v.mu.Lock()
		delete(v.cache, "Googlebot|66.249.66.1") // force a real lookup each time
		v.mu.Unlock()
		if v.Verify("Googlebot", "66.249.66.1") == Confirmed {
			verified++
		}
	}
	close(stop)
	wg.Wait()
	if verified != 20 {
		t.Errorf("real Googlebot verified %d/20 times during the attack", verified)
	}
}
