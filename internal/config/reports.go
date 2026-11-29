package config

import (
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/report"
)

// Reports tell others of the addresses tempeh blocked for an attack:
// AbuseIPDB, for those who turn it on.
type Reports struct {
	AbuseIPDB ReportSetting `yaml:"abuseipdb"`
}

// ReportSetting is reports.abuseipdb. Left out, dry_run is on, and the
// limits are report.DefaultDailyLimit and report.DefaultCooldown.
type ReportSetting struct {
	Enabled    bool          `yaml:"enabled"`
	DryRun     *bool         `yaml:"dry_run"`
	DailyLimit *int          `yaml:"daily_limit"`
	Cooldown   time.Duration `yaml:"cooldown"`
	// Comment goes after the rule's title in each report: plain text.
	Comment string `yaml:"comment"`
	// Rules: what to report a rule's block as, by its id, a pattern of
	// ids (* and ?), or tag:<tag> (a Sigma rule's tags); [] reports none.
	// Over the rule's own report:.
	Rules map[string][]string `yaml:"rules"`
}

// Dry reports whether reports are only decided on, not sent.
func (s ReportSetting) Dry() bool { return s.DryRun == nil || *s.DryRun }

// Limit is the reports a day.
func (s ReportSetting) Limit() int {
	if s.DailyLimit == nil {
		return report.DefaultDailyLimit
	}
	return *s.DailyLimit
}

// RuleCategories are the rules' categories by AbuseIPDB's numbers.
func (s ReportSetting) RuleCategories() map[string][]int {
	out := make(map[string][]int, len(s.Rules))
	for k, names := range s.Rules {
		c, _ := report.ParseCategories(names)
		if c == nil {
			c = []int{}
		}
		out[k] = c
	}
	return out
}

func checkReports(r *Reports) error {
	s := r.AbuseIPDB
	if s.DailyLimit != nil && (*s.DailyLimit < 0 || *s.DailyLimit > 50_000) {
		return fmt.Errorf("reports.abuseipdb.daily_limit: from 0 to 50000 (AbuseIPDB's own: 1000 a day on the free plan)")
	}
	if s.Cooldown != 0 && (s.Cooldown < 15*time.Minute || s.Cooldown > 30*24*time.Hour) {
		return fmt.Errorf("reports.abuseipdb.cooldown: from 15m (AbuseIPDB takes one report per address in 15 minutes) to 720h")
	}
	if err := CheckReportComment(s.Comment); err != nil {
		return fmt.Errorf("reports.abuseipdb.comment: %w", err)
	}
	for k, names := range s.Rules {
		if _, err := CheckReportRule(k, names); err != nil {
			return fmt.Errorf("reports.abuseipdb.rules: %w", err)
		}
	}
	return nil
}

// CheckReportComment checks reports.abuseipdb.comment, or a report's own
// text: one line of plain text, 300 characters at most.
func CheckReportComment(s string) error {
	if utf8.RuneCountInString(s) > 300 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return fmt.Errorf("one line of plain text, 300 characters at most")
	}
	return nil
}

// CheckReportRule checks an entry of reports.abuseipdb.rules: its key a
// rule id, a pattern of ids (* and ?) or tag:<tag>, its categories
// AbuseIPDB's. It gives the categories by AbuseIPDB's numbers.
func CheckReportRule(k string, names []string) ([]int, error) {
	tag, isTag := strings.CutPrefix(k, "tag:")
	switch {
	case k == "" || isTag && tag == "":
		return nil, fmt.Errorf("a rule id, a pattern such as sigma-*, or tag:<tag>")
	case !isTag:
		if _, err := path.Match(k, ""); err != nil {
			return nil, fmt.Errorf("%q: %v", k, err)
		}
	}
	c, err := report.ParseCategories(names)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k, err)
	}
	return c, nil
}
