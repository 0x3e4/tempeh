package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/lookup"
	"github.com/0x3e4/tempeh/internal/report"
)

// ReportOptions are the AbuseIPDB reports' settings in effect: tempeh.yaml's
// reports.abuseipdb, the defaults, and AbuseIPDB's key as the service keys
// have it. Reports stay off with privacy.addresses: pseudonymize, and
// without the key.
func ReportOptions(cfg *config.Config, secrets map[string]string) report.Options {
	s := cfg.Reports.AbuseIPDB
	o := report.Options{Enabled: s.Enabled, DryRun: s.Dry(), DailyLimit: s.Limit(), Cooldown: s.Cooldown, Comment: s.Comment, Rules: s.RuleCategories()}
	o.Key, _ = ServiceKey(cfg, secrets, "abuseipdb")
	if ReportOffWhy(cfg, secrets) != "" {
		o.Enabled = false
	}
	return o
}

// ReportOffWhy is why reports turned on in tempeh.yaml stay off, "" if
// they do not.
func ReportOffWhy(cfg *config.Config, secrets map[string]string) string {
	switch {
	case cfg.Privacy.Addresses == "pseudonymize":
		return "privacy.addresses is pseudonymize: tempeh sends no address to a third party"
	case cfg.Services().Provider("abuseipdb") == nil || cfg.Services().Provider("abuseipdb").Lookup == nil:
		return "no AbuseIPDB definition with a lookup: the check before each report needs it"
	}
	if k, _ := ServiceKey(cfg, secrets, "abuseipdb"); k == "" {
		return "AbuseIPDB needs a key: set it under service keys, or TEMPEH_ABUSEIPDB_KEY"
	}
	return ""
}

// ReportCheck is the check before a report, at the AbuseIPDB lookups'
// client: an answer kept, else a lookup (which counts against their daily
// limit). An address AbuseIPDB knows as benign, a CDN's, a mobile
// network's or a search engine's is not reported: many clients share it,
// or it is not what tempeh took it for.
func ReportCheck(set *lookup.Set) report.Check {
	return func(ctx context.Context, addr netip.Addr) (string, error) {
		c := set.Client("abuseipdb")
		if c == nil {
			return "", errNoCheck
		}
		a := c.Known(addr)
		if a == nil {
			var err error
			if a, err = c.Lookup(ctx, addr); err != nil {
				return "", err
			}
		}
		white, okW := a.Values["whitelisted"].(bool)
		usage, okU := a.Values["usage"].(string)
		switch {
		case !okW || !okU || usage == "" || slices.Contains(a.Misfits, "usage") || slices.Contains(a.Misfits, "whitelisted"):
			return "AbuseIPDB's answer holds no whitelisted and usage: the check cannot tell", nil
		case white:
			return "AbuseIPDB knows the address as benign (whitelisted)", nil
		case strings.Contains(usage, "Content Delivery Network"):
			return "a content delivery network's address: many clients share it", nil
		case strings.Contains(usage, "Mobile"):
			return "a mobile network's address: many clients share it", nil
		case strings.Contains(usage, "Search Engine Spider"):
			return "a search engine's crawler", nil
		}
		return "", nil
	}
}

type errString string

func (e errString) Error() string { return string(e) }

const errNoCheck = errString("AbuseIPDB has no lookup to check the address with")

// ReportsReport is reporting for admins: its settings, the rules it
// reports and as what, and how it stands.
type ReportsReport struct {
	Enabled    bool          `json:"enabled"` // as tempeh.yaml says
	On         bool          `json:"on"`
	OffWhy     string        `json:"off_why,omitempty"`
	DryRun     bool          `json:"dry_run"`
	DailyLimit int           `json:"daily_limit"`
	Cooldown   string        `json:"cooldown"`
	Comment    string        `json:"comment"` // an example: a rule's title, then this
	Rules      []ReportRule  `json:"rules"`
	Writes     bool          `json:"writes"`
	Why        string        `json:"why,omitempty"`
	Status     report.Status `json:"status"`
}

// ReportRule is a rule whose enforced block would be reported.
type ReportRule struct {
	ID         string   `json:"id"`
	Title      string   `json:"title,omitempty"`
	Mode       string   `json:"mode"`
	Action     string   `json:"action"`
	Categories []string `json:"categories"`
	From       string   `json:"from"` // the rule, or tempeh.yaml
}

func (a *API) reportsReport() ReportsReport {
	cfg, sec := a.Config(), a.secretValues()
	s := cfg.Reports.AbuseIPDB
	o := ReportOptions(cfg, sec)
	rep := ReportsReport{Enabled: s.Enabled, OffWhy: ReportOffWhy(cfg, sec), DryRun: s.Dry(), DailyLimit: s.Limit(), Cooldown: o.Cooldown.String(),
		Comment: report.Comment("Rule title", "", s.Comment), Rules: []ReportRule{}}
	if !rep.Enabled {
		rep.OffWhy = ""
	}
	r := a.Edge.Reporter
	if r != nil {
		rep.On = r.Options().Enabled
		rep.Status = r.Status()
		if rep.Cooldown = r.Options().Cooldown.String(); rep.Cooldown == "0s" {
			rep.Cooldown = report.DefaultCooldown.String()
		}
	} else {
		rep.Status.Recent = []report.Outcome{}
	}
	for _, st := range a.Edge.Engine.Rules().Stats() {
		m := st.Meta
		if m.Phase == engine.PhaseResponse {
			continue // after the answer: no block to report
		}
		match := engine.Match{Rule: m.ID, Report: m.Report, Tags: m.Tags, ThirdParty: m.ThirdParty}
		var cats []int
		var from string
		if r != nil {
			cats, from = r.Categories(&match)
		}
		if len(cats) == 0 {
			continue
		}
		rr := ReportRule{ID: m.ID, Title: m.Title, Mode: string(m.Mode), Action: string(m.Action), From: from}
		for _, c := range cats {
			rr.Categories = append(rr.Categories, report.CategoryName(c))
		}
		rep.Rules = append(rep.Rules, rr)
	}
	fs := a.configFileState()
	rep.Writes, rep.Why = fs.Writes, fs.Why
	return rep
}

func (a *API) listReports(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.reportsReport())
}

// ReportRequest changes the reports' settings; a field left out stays.
type ReportRequest struct {
	Enabled    *bool `json:"enabled"`
	DryRun     *bool `json:"dry_run"`
	DailyLimit *int  `json:"daily_limit"`
}

func (a *API) setReports(w http.ResponseWriter, r *http.Request) {
	var req ReportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cur := a.Config().Reports.AbuseIPDB
	at := func(k string) []string { return []string{"reports", "abuseipdb", k} }
	var ops []ConfigOp
	var changed []string
	if req.Enabled != nil && *req.Enabled != cur.Enabled {
		ops, changed = append(ops, ConfigOp{Set: at("enabled"), Value: *req.Enabled}), append(changed, "enabled")
	}
	if req.DryRun != nil && *req.DryRun != cur.Dry() {
		// Written either way: off is the one that sends reports, and on
		// stays on when a default changes.
		ops, changed = append(ops, ConfigOp{Set: at("dry_run"), Value: *req.DryRun}), append(changed, "dry_run")
	}
	if req.DailyLimit != nil && *req.DailyLimit != cur.Limit() {
		if *req.DailyLimit < 0 || *req.DailyLimit > 50_000 {
			writeErr(w, http.StatusBadRequest, "daily_limit: from 0 to 50000")
			return
		}
		if *req.DailyLimit == report.DefaultDailyLimit && cur.DailyLimit != nil {
			ops = append(ops, ConfigOp{Delete: at("daily_limit")})
		} else {
			ops = append(ops, ConfigOp{Set: at("daily_limit"), Value: *req.DailyLimit})
		}
		changed = append(changed, "daily_limit")
	}
	note(r, "service", "abuseipdb")
	note(r, "changed", strings.Join(changed, ","))
	if len(ops) > 0 {
		yes, handled := a.toFile(w)
		switch {
		case handled:
			return
		case !yes:
			writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change reports.abuseipdb there")
			return
		}
		if !a.inFile(w, r, ops...) {
			return
		}
	}
	a.listReports(w, r)
}
