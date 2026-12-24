package login

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)

var home = Place{Country: "AT", ASN: 8447, Device: DeviceKey("chrome", "t13d1516h2_8daaf6152771_02713d6af862")}

// Nothing is unusual while an account is learned, then only a coarse
// change: a new country, a data centre, Tor. A new network or device is
// said, not flagged.
func TestKnownJudge(t *testing.T) {
	k := NewKnown(KnownOptions{})
	abroad := Place{Country: "BR", ASN: 28573, Device: home.Device}
	if j := k.Judge("acct", abroad, t0); j.Known != 0 || len(j.Unusual) != 0 {
		t.Fatalf("an account never seen: %+v", j)
	}
	for i := range DefaultLearn - 1 {
		k.Learn("acct", home, t0.Add(time.Duration(i)*time.Hour))
	}
	if j := k.Judge("acct", abroad, t0.Add(5*time.Hour)); j.Known != DefaultLearn-1 || len(j.Unusual) != 0 || !j.NewNetwork {
		t.Fatalf("still learning: %+v", j)
	}
	k.Learn("acct", home, t0.Add(3*time.Hour))
	now := t0.Add(5 * time.Hour)
	for _, c := range []struct {
		name string
		p    Place
		want []string
		net  bool
		dev  bool
	}{
		{"home", home, nil, false, false},
		{"home, its TLS session resumed", Place{Country: "AT", ASN: 8447, Device: DeviceKey("chrome", "t13d1517h2_8daaf6152771_b0da82dd1658")}, nil, false, false},
		{"another network at home", Place{Country: "AT", ASN: 1764, Device: home.Device}, nil, true, false},
		{"another device at home", Place{Country: "AT", ASN: 8447, Device: DeviceKey("firefox", "t13d1715h2_5b57614c22b0_3d5424432f57")}, nil, false, true},
		{"abroad", abroad, []string{NewCountry}, true, false},
		{"a data centre at home", Place{Country: "AT", ASN: 16509, Hosting: true}, []string{Datacenter}, true, false},
		{"a data centre abroad", Place{Country: "US", ASN: 16509, Hosting: true}, []string{NewCountry, Datacenter}, true, false},
		{"Tor", Place{Country: "T1", Tor: true}, []string{Tor}, false, false},
		{"no country known", Place{ASN: 8447, Device: home.Device}, nil, false, false},
	} {
		j := k.Judge("acct", c.p, now)
		if !slices.Equal(j.Unusual, c.want) || j.NewNetwork != c.net || j.NewDevice != c.dev || j.Known != DefaultLearn {
			t.Errorf("%s: %+v, want %v net %v dev %v", c.name, j, c.want, c.net, c.dev)
		}
	}
	// Once a good login came from there, it is usual.
	k.Learn("acct", abroad, now)
	k.Learn("acct", Place{Country: "AT", ASN: 16509, Hosting: true}, now)
	if j := k.Judge("acct", abroad, now.Add(time.Hour)); len(j.Unusual) != 0 {
		t.Errorf("abroad, learned: %+v", j)
	}
	if j := k.Judge("acct", Place{Country: "AT", ASN: 16509, Hosting: true}, now.Add(time.Hour)); len(j.Unusual) != 0 {
		t.Errorf("a data centre, learned: %+v", j)
	}
	// A country not seen again for forget is new again.
	if j := k.Judge("acct", abroad, now.Add(DefaultForget+time.Hour)); !slices.Equal(j.Unusual, []string{NewCountry}) {
		t.Errorf("forgotten: %+v", j)
	}
	if j := k.Judge("other", abroad, now); j.Known != 0 || len(j.Unusual) != 0 {
		t.Errorf("another account: %+v", j)
	}
}

// A login read again (the log restored, another worker's late event) adds
// its place, but is not counted twice.
func TestKnownLearnOnce(t *testing.T) {
	k := NewKnown(KnownOptions{Learn: 2})
	k.Learn("acct", home, t0)
	k.Learn("acct", home, t0)
	k.Learn("acct", Place{Country: "DE"}, t0.Add(-time.Minute))
	if j := k.Judge("acct", Place{Country: "BR"}, t0); j.Known != 1 || len(j.Unusual) != 0 {
		t.Fatalf("counted twice: %+v", j)
	}
	k.Learn("acct", home, t0.Add(time.Minute))
	if j := k.Judge("acct", Place{Country: "DE"}, t0.Add(time.Hour)); j.Known != 2 || len(j.Unusual) != 0 {
		t.Errorf("DE learned from the late one: %+v", j)
	}
}

// What one account keeps, and how many accounts, are bounded.
func TestKnownBounds(t *testing.T) {
	k := NewKnown(KnownOptions{Learn: 1, MaxAccounts: 3})
	for i := range maxCountries + 4 {
		k.Learn("acct", Place{Country: fmt.Sprintf("C%d", i)}, t0.Add(time.Duration(i)*time.Minute))
	}
	k.mu.Lock()
	n, has := len(k.accounts["acct"].Countries), k.accounts["acct"].Countries["C0"]
	k.mu.Unlock()
	if n != maxCountries || !has.IsZero() {
		t.Errorf("countries %d, the oldest kept: %v", n, !has.IsZero())
	}
	for i, a := range []string{"b", "c", "d"} {
		k.Learn(a, home, t0.Add(time.Duration(i+100)*time.Minute))
	}
	if all, _ := k.Accounts(); all != 3 {
		t.Errorf("accounts %d", all)
	}
	if j := k.Judge("acct", home, t0.Add(time.Hour)); j.Known != 0 {
		t.Errorf("the account longest without a good login stayed: %+v", j)
	}
}

func TestKnownForget(t *testing.T) {
	k := NewKnown(KnownOptions{Learn: 1, Forget: time.Hour})
	now := time.Now()
	k.Learn("old", home, now.Add(-2*time.Hour))
	k.Learn("new", home, now.Add(-2*time.Hour))
	k.Learn("new", Place{Country: "DE"}, now)
	k.Forget()
	if all, _ := k.Accounts(); all != 1 {
		t.Fatalf("accounts %d", all)
	}
	if j := k.Judge("new", home, now); !slices.Equal(j.Unusual, []string{NewCountry}) {
		t.Errorf("AT forgotten: %+v", j)
	}
}

// What is kept between runs comes back, and two copies merge.
func TestKnownSnapshot(t *testing.T) {
	a := NewKnown(KnownOptions{Learn: 2})
	a.Learn("acct", home, t0)
	a.Learn("acct", home, t0.Add(time.Hour))
	data, err := a.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	b := NewKnown(KnownOptions{Learn: 2})
	b.Learn("acct", Place{Country: "DE", Hosting: true}, t0.Add(2*time.Hour))
	if err := b.Restore(data); err != nil {
		t.Fatal(err)
	}
	if j := b.Judge("acct", home, t0.Add(3*time.Hour)); j.Known != 2 || len(j.Unusual) != 0 {
		t.Errorf("AT came back: %+v", j)
	}
	if j := b.Judge("acct", Place{Country: "DE", Hosting: true}, t0.Add(3*time.Hour)); len(j.Unusual) != 0 {
		t.Errorf("DE and the data centre stayed: %+v", j)
	}
	if err := b.Restore([]byte("not gzip")); err == nil {
		t.Error("garbage restored")
	}
}

// A login from another country than the last good one's is fast travel
// when no one gets there that quickly, also between countries both known.
func TestKnownFastTravel(t *testing.T) {
	far := func(a, b string) (float64, bool) {
		switch a + b {
		case "ATUS", "USAT":
			return 6000, true
		case "ATDE", "DEAT":
			return 0, true // neighbours
		}
		return 0, false
	}
	k := NewKnown(KnownOptions{Learn: 2}).WithDistance(far)
	k.Learn("acct", home, t0)
	k.Learn("acct", Place{Country: "US"}, t0.Add(24*time.Hour))
	k.Learn("acct", home, t0.Add(48*time.Hour)) // both usual now; the last one in AT
	at := t0.Add(48 * time.Hour)
	for _, c := range []struct {
		name    string
		p       Place
		after   time.Duration
		want    []string
		km, min int
	}{
		{"the US an hour later", Place{Country: "US"}, time.Hour, []string{FastTravel}, 6000, 60},
		{"the US ten hours later", Place{Country: "US"}, 10 * time.Hour, nil, 6000, 600},
		{"a neighbour a minute later", Place{Country: "DE"}, time.Minute, []string{NewCountry}, 0, 0},
		{"home again", home, time.Minute, nil, 0, 0},
		{"a country the map lacks", Place{Country: "XX"}, time.Minute, []string{NewCountry}, 0, 0},
		{"through Tor", Place{Country: "T1", Tor: true}, time.Minute, []string{Tor}, 0, 0},
		{"another worker's clock", Place{Country: "US"}, -time.Minute, []string{FastTravel}, 6000, 1},
	} {
		j := k.Judge("acct", c.p, at.Add(c.after))
		if !slices.Equal(j.Unusual, c.want) || j.TravelKM != c.km || j.TravelMinutes != c.min || c.km > 0 && j.TravelFrom != "AT" {
			t.Errorf("%s: %+v", c.name, j)
		}
	}
	// A Tor login since moves no country, nor its time.
	k.Learn("acct", Place{Country: "T1", Tor: true}, at.Add(9*time.Hour))
	if j := k.Judge("acct", Place{Country: "US"}, at.Add(10*time.Hour)); len(j.Unusual) != 0 || j.TravelMinutes != 600 {
		t.Errorf("after a Tor login: %+v", j)
	}
	// While learning, it is said but not flagged.
	n := NewKnown(KnownOptions{Learn: 5}).WithDistance(far)
	n.Learn("new", home, t0)
	if j := n.Judge("new", Place{Country: "US"}, t0.Add(time.Hour)); len(j.Unusual) != 0 || j.TravelKM != 6000 {
		t.Errorf("learning: %+v", j)
	}
	// The last country comes back with a snapshot.
	data, _ := k.Snapshot()
	r := NewKnown(KnownOptions{Learn: 2}).WithDistance(far)
	if err := r.Restore(data); err != nil {
		t.Fatal(err)
	}
	if j := r.Judge("acct", Place{Country: "US"}, at.Add(time.Hour)); !slices.Equal(j.Unusual, []string{FastTravel}) {
		t.Errorf("restored: %+v", j)
	}
}

func TestKnownAlert(t *testing.T) {
	k := NewKnown(KnownOptions{})
	if k.Alert("acct", t0) {
		t.Error("an account never seen")
	}
	k.Learn("acct", home, t0)
	if !k.Alert("acct", t0) || k.Alert("acct", t0.Add(time.Minute)) || !k.Alert("acct", t0.Add(alertEvery)) {
		t.Error("once an hour")
	}
	var nilKnown *Known
	if nilKnown.Alert("acct", t0) || len(nilKnown.Judge("acct", home, t0).Unusual) != 0 {
		t.Error("off")
	}
	nilKnown.Learn("acct", home, t0)
}
