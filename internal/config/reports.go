package config

import (
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"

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
	if len(s.Comment) > 300 || strings.IndexFunc(s.Comment, unicode.IsControl) >= 0 {
		return fmt.Errorf("reports.abuseipdb.comment: one line of plain text, 300 bytes at most")
	}
	for k, names := range s.Rules {
		switch tag, isTag := strings.CutPrefix(k, "tag:"); {
		case k == "" || isTag && tag == "":
			return fmt.Errorf("reports.abuseipdb.rules: a rule id, a pattern such as sigma-*, or tag:<tag>")
		case !isTag:
			if _, err := path.Match(k, ""); err != nil {
				return fmt.Errorf("reports.abuseipdb.rules: %q: %v", k, err)
			}
		}
		if _, err := report.ParseCategories(names); err != nil {
			return fmt.Errorf("reports.abuseipdb.rules: %s: %w", k, err)
		}
	}
	return nil
}
