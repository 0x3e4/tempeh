package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/lookup"
	"github.com/0x3e4/tempeh/internal/netguard"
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
	Enabled    bool         `json:"enabled"` // as tempeh.yaml says
	On         bool         `json:"on"`
	OffWhy     string       `json:"off_why,omitempty"`
	DryRun     bool         `json:"dry_run"`
	DailyLimit int          `json:"daily_limit"`
	Cooldown   string       `json:"cooldown"`
	Comment    string       `json:"comment"` // an example: a rule's title, then text
	Text       string       `json:"text"`    // reports.abuseipdb.comment
	Rules      []ReportRule `json:"rules"`
	// Mappings are reports.abuseipdb.rules, as tempeh.yaml has them now.
	Mappings []ReportMapping `json:"mappings"`
	// Categories are AbuseIPDB's, by name, in its order.
	Categories []string `json:"categories"`
	// ByHand: an address can be reported by hand (why not, if not).
	ByHand    bool          `json:"by_hand"`
	ByHandWhy string        `json:"by_hand_why,omitempty"`
	Writes    bool          `json:"writes"`
	Why       string        `json:"why,omitempty"`
	Status    report.Status `json:"status"`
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

// ReportMapping is an entry of reports.abuseipdb.rules: a rule id, a
// pattern of ids or tag:<tag>, what it reports blocks as ([] none), and
// how many of the rules loaded it fits.
type ReportMapping struct {
	Key        string   `json:"key"`
	Categories []string `json:"categories"`
	Fits       int      `json:"fits"`
}

func (a *API) reportsReport(ctx context.Context) ReportsReport {
	cfg, sec := a.Config(), a.secretValues()
	s := cfg.Reports.AbuseIPDB
	o := ReportOptions(cfg, sec)
	rep := ReportsReport{Enabled: s.Enabled, OffWhy: ReportOffWhy(cfg, sec), DryRun: s.Dry(), DailyLimit: s.Limit(), Cooldown: o.Cooldown.String(),
		Comment: report.Comment("Rule title", "", s.Comment), Text: s.Comment, Rules: []ReportRule{}, Mappings: []ReportMapping{}}
	for n := 1; n <= len(report.Categories); n++ {
		rep.Categories = append(rep.Categories, report.CategoryName(n))
	}
	if why := ReportOffWhy(cfg, sec); why != "" {
		rep.ByHandWhy = why
	} else {
		rep.ByHand = a.Edge.Reporter != nil
	}
	if !rep.Enabled {
		rep.OffWhy = ""
	}
	rules := a.Edge.Engine.Rules().Stats()
	for _, k := range slices.Sorted(maps.Keys(s.Rules)) {
		m := ReportMapping{Key: k, Categories: []string{}}
		cats, _ := report.ParseCategories(s.Rules[k])
		for _, c := range cats {
			m.Categories = append(m.Categories, report.CategoryName(c))
		}
		for _, st := range rules {
			if st.Meta.Phase != engine.PhaseResponse && !st.Meta.ThirdParty && report.Fits(k, st.Meta.ID, st.Meta.Tags) {
				m.Fits++
			}
		}
		rep.Mappings = append(rep.Mappings, m)
	}
	r := a.Edge.Reporter
	if r != nil {
		rep.On = r.Options().Enabled
		rep.Status = r.Status()
		rep.Status.Recent = r.Latest(ctx) // with Redis, every worker's
		if rep.Cooldown = r.Options().Cooldown.String(); rep.Cooldown == "0s" {
			rep.Cooldown = report.DefaultCooldown.String()
		}
	} else {
		rep.Status.Recent = []report.Outcome{}
	}
	for _, st := range rules {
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

func (a *API) listReports(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.reportsReport(r.Context()))
}

// ReportRequest changes the reports' settings; a field left out stays.
type ReportRequest struct {
	Enabled    *bool   `json:"enabled"`
	DryRun     *bool   `json:"dry_run"`
	DailyLimit *int    `json:"daily_limit"`
	Comment    *string `json:"comment"`
	// Rules: what to report a rule's block as, by a rule id, a pattern of
	// ids or tag:<tag>, as reports.abuseipdb.rules has it: [] reports
	// none, null takes the entry out (the rule's own report: holds again).
	Rules map[string]*[]string `json:"rules"`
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
	if req.Comment != nil {
		c := strings.TrimSpace(*req.Comment)
		if err := config.CheckReportComment(c); err != nil {
			writeErr(w, http.StatusBadRequest, "comment: "+err.Error())
			return
		}
		switch {
		case c == cur.Comment:
		case c == "":
			ops, changed = append(ops, ConfigOp{Delete: at("comment")}), append(changed, "comment")
		default:
			ops, changed = append(ops, ConfigOp{Set: at("comment"), Value: c}), append(changed, "comment")
		}
	}
	if len(req.Rules) > 100 {
		writeErr(w, http.StatusBadRequest, "rules: 100 entries at most in one change")
		return
	}
	keys := slices.Sorted(maps.Keys(req.Rules))
	for _, k := range keys {
		v := req.Rules[k]
		old, had := cur.Rules[k]
		if v == nil {
			// Whatever tempeh.yaml holds may be taken out.
			if had {
				ops, changed = append(ops, ConfigOp{Delete: []string{"reports", "abuseipdb", "rules", k}}), append(changed, "rules")
			}
			continue
		}
		// What the dashboard writes, narrower than what tempeh.yaml loads
		// (which stays as it was): a key one sees whole in the table.
		if len(k) > 200 || strings.IndexFunc(k, unicode.IsControl) >= 0 || strings.TrimSpace(k) != k {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("rules: %q: a rule id, a pattern or tag:<tag> of 200 bytes at most, without spaces at either end", clip(k, 64)))
			return
		}
		cats, err := config.CheckReportRule(k, *v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "rules: "+err.Error())
			return
		}
		names := make([]string, 0, len(cats)) // by name, each once: as the dashboard shows them
		for _, c := range cats {
			names = append(names, report.CategoryName(c))
		}
		if oldCats, _ := report.ParseCategories(old); had && slices.Equal(oldCats, cats) {
			continue
		}
		ops, changed = append(ops, ConfigOp{Set: []string{"reports", "abuseipdb", "rules", k}, Value: names}), append(changed, "rules")
	}
	changed = slices.Compact(changed)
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

// ReportByHand reports one address to AbuseIPDB as the operator decided
// on it: what it did (categories) and, if they like, a line of their own.
// Anyway sends it over what the check before a report says.
type ReportByHand struct {
	IP         string   `json:"ip"`
	Categories []string `json:"categories"`
	Comment    string   `json:"comment"`
	Anyway     bool     `json:"anyway"`
}

func (a *API) reportByHand(w http.ResponseWriter, r *http.Request) {
	var req ReportByHand
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if why := ReportOffWhy(a.Config(), a.secretValues()); why != "" || a.Edge.Reporter == nil {
		if why == "" {
			why = "reports are not set up"
		}
		writeErr(w, http.StatusConflict, why)
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ip: one address, such as 203.0.113.7")
		return
	}
	addr = addr.Unmap().WithZone("")
	if why := netguard.Public(addr); why != "" {
		writeErr(w, http.StatusBadRequest, "ip: "+addr.String()+" is "+why+"; AbuseIPDB takes addresses on the internet only")
		return
	}
	for _, p := range append(a.Config().Protected(), single(a.mcpAddr(r))) {
		if p.IsValid() && overlaps(p, single(addr)) { // also a prefix written as ::ffff:a.b.c.d/1xx
			writeErr(w, http.StatusBadRequest, "ip: "+addr.String()+" is in "+p.String()+", which tempeh does not report (trusted_proxies, kernel.never_escalate, dashboard.mcp.allow_from, or your own address)")
			return
		}
	}
	cats, err := report.ParseCategories(req.Categories)
	switch {
	case err != nil:
		writeErr(w, http.StatusBadRequest, "categories: "+err.Error())
		return
	case len(cats) == 0:
		writeErr(w, http.StatusBadRequest, "categories: say what the address did, such as web_app_attack")
		return
	}
	text := strings.TrimSpace(req.Comment)
	if err := config.CheckReportComment(text); err != nil {
		writeErr(w, http.StatusBadRequest, "comment: "+err.Error())
		return
	}
	note(r, "service", "abuseipdb")
	note(r, "ip", a.shown(addr.String()))
	note(r, "anyway", req.Anyway)
	out, err := a.Edge.Reporter.ByHand(r.Context(), addr, cats, text, req.Anyway)
	var ce *report.CheckError
	switch {
	case errors.As(err, &ce):
		// The dashboard asks whether to send it anyway.
		writeJSON(w, http.StatusConflict, map[string]string{"error": ce.Why, "check": ce.Why})
		return
	case errors.Is(err, report.ErrDuplicate):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil && out.Result == "":
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}
