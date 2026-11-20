// Package report tells AbuseIPDB of the addresses tempeh blocked for an
// attack, for those who turn it on: only enforced blocks by rules that name
// what the attack was, after a check that the address is no CDN, mobile
// network or one AbuseIPDB knows as benign, at most once a day per address
// and within a daily limit, dry run first. A report carries the rule's
// title and the time, nothing of the request (paths and headers can hold
// what is nobody else's).
package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Categories are AbuseIPDB's (abuseipdb.com/categories), by the names a
// rule's report: and reports.abuseipdb.rules take.
var Categories = map[string]int{
	"dns_compromise": 1, "dns_poisoning": 2, "fraud_orders": 3, "ddos_attack": 4, "ftp_brute_force": 5,
	"ping_of_death": 6, "phishing": 7, "fraud_voip": 8, "open_proxy": 9, "web_spam": 10, "email_spam": 11,
	"blog_spam": 12, "vpn_ip": 13, "port_scan": 14, "hacking": 15, "sql_injection": 16, "spoofing": 17,
	"brute_force": 18, "bad_web_bot": 19, "exploited_host": 20, "web_app_attack": 21, "ssh": 22, "iot_targeted": 23,
}

// CategoryName is a category's name, or its number for one without.
func CategoryName(n int) string {
	for name, id := range Categories {
		if id == n {
			return name
		}
	}
	return strconv.Itoa(n)
}

// ParseCategories reads category names (or AbuseIPDB's numbers), sorted,
// each once.
func ParseCategories(names []string) ([]int, error) {
	var out []int
	for _, s := range names {
		s = strings.ToLower(strings.TrimSpace(s))
		n, ok := Categories[s]
		if !ok {
			i, err := strconv.Atoi(s)
			if err != nil || i < 1 || i > len(Categories) {
				return nil, fmt.Errorf("%q is no AbuseIPDB category (web_app_attack, sql_injection, brute_force, bad_web_bot, hacking, port_scan and the others at abuseipdb.com/categories)", s)
			}
			n = i
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}
