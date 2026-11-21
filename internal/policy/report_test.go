package policy

import (
	"strings"
	"testing"
)

// A rule that reads what others say of the client is one whose block is
// never reported; words in a string are not read.
func TestThirdParty(t *testing.T) {
	for when, want := range map[string]bool{
		`"tor" in client.feeds`:                                  true,
		`client.lookups.greynoise.classification == "malicious"`: true,
		`client . lookups.abuseipdb.score >= 75`:                 true,
		`client["feeds"].size() > 0`:                             true,
		`req.path == "client.feeds" || client.country == "X"`:    false,
		`req.path.matches('client\\.lookups')`:                   false,
		`client.feedsx == 1`:                                     false,
		`req.path.startsWith("/.env")`:                           false,
	} {
		if got := ThirdParty(when); got != want {
			t.Errorf("%s: %v", when, got)
		}
	}
}

// report: names AbuseIPDB's categories; another word is refused.
func TestReportField(t *testing.T) {
	r, err := Compile(Spec{ID: "x", When: `req.path == "/.env"`, Action: "block", Report: []string{"web_app_attack"}}, "")
	if err != nil || r.Meta().Report[0] != "web_app_attack" || r.Meta().ThirdParty {
		t.Fatalf("%v %+v", err, r.Meta())
	}
	if _, err := Compile(Spec{ID: "y", When: `true`, Action: "block", Report: []string{"evil"}}, ""); err == nil || !strings.Contains(err.Error(), "report") {
		t.Errorf("an unknown category: %v", err)
	}
	r, _ = Compile(Spec{ID: "z", When: `"tor" in client.feeds`, Action: "block", Report: []string{"hacking"}}, "")
	if !r.Meta().ThirdParty {
		t.Error("a rule on a list is not marked")
	}
}

// A response-phase rule blocks nothing a report could name.
func TestReportNotOnResponse(t *testing.T) {
	if _, err := Compile(Spec{ID: "r", When: `resp.status == 500`, Phase: "response", Action: "block", Report: []string{"hacking"}}, ""); err == nil {
		t.Error("report: on a response-phase rule")
	}
}
