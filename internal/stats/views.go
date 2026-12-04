package stats

import "github.com/0x3e4/tempeh/internal/classify"

// Pages and Referrers are the pages people viewed and where their visits
// came from: the host of the Referer, Direct for a visit without one.
const (
	Pages     = "pages"
	Referrers = "referrers"
	Direct    = "(direct)" // no host name has parentheses
)

// Views counts the page views of a minute or a day (Observation.PageView):
// those of people (a browser, or one an AI drives for a user) and their
// visits, apart from those of bots and other clients, which come without
// a Referer every time and would count a visit each.
type Views struct {
	PageViews    uint64 `json:"page_views,omitempty"`
	Visits       uint64 `json:"visits,omitempty"`
	BotPageViews uint64 `json:"bot_page_views,omitempty"`
}

// person says whether a client of category is a person's browser.
func person(category string) bool {
	return category == classify.Browser || category == classify.AIAgent
}

func (v *Views) add(o *Observation) {
	switch {
	case !o.PageView:
	case !person(o.Category):
		v.BotPageViews++
	default:
		v.PageViews++
		if o.Visit {
			v.Visits++
		}
	}
}

// viewKeys gives the pages and referrers tables their keys of a person's
// page view.
func viewKeys(o *Observation, path string, one func(dim, key string)) {
	if !o.PageView || !person(o.Category) {
		return
	}
	one(Pages, path)
	if o.Visit {
		from := o.Referrer
		if from == "" {
			from = Direct
		}
		one(Referrers, from)
	}
}
