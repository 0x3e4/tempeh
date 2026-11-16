package api

import (
	"regexp"
	"slices"
	"testing"

	"github.com/0x3e4/tempeh/internal/search"
)

// The dashboard suggests and lists the fields a query names: its list is
// the one internal/search reads, in the same order.
func TestDashboardQueryFields(t *testing.T) {
	js, err := dashboardFiles.ReadFile("dashboard/app.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const QUERY_FIELDS = \[(.*?)\n  \];`).FindSubmatch(js)
	if block == nil {
		t.Fatal("app.js has no QUERY_FIELDS")
	}
	var got []string
	for _, m := range regexp.MustCompile(`\n    \["([a-z0-9_]+)", "`).FindAllSubmatch(block[1], -1) {
		got = append(got, string(m[1]))
	}
	if want := search.Names(); !slices.Equal(got, want) {
		t.Errorf("the dashboard's fields\n%v\nare not internal/search's\n%v", got, want)
	}
}
