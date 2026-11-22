package engine

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// A Read is a value a rule's condition reads of a request, as the rule
// names it (client.asn, request.headers["user-agent"], cs-uri-query): what
// the rule tester shows beside a match, so one sees why it matched.
type Read struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Reader is a rule that can say what it reads of a request.
type Reader interface {
	Reads(req *Request) []Read
}

// ReadsOf is what rule reads of req, nil for a rule that cannot say.
func ReadsOf(rule Rule, req *Request) []Read {
	if r, ok := rule.(Reader); ok {
		return r.Reads(req)
	}
	return nil
}

// maxReadValue cuts a value shown as read: a header or a body field can be
// long, and the tester lists fifty matches.
const maxReadValue = 160

// ShowValue is v as the tester shows it: text as it is, lists and maps in
// brackets, at most maxReadValue characters.
func ShowValue(v any) string {
	var s string
	switch x := v.(type) {
	case nil:
		s = "none"
	case string:
		s = x
	case []string:
		s = "[" + strings.Join(x, ", ") + "]"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = ShowValue(e)
		}
		s = "[" + strings.Join(parts, ", ") + "]"
	case map[string]string:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + ": " + x[k]
		}
		s = "{" + strings.Join(parts, ", ") + "}"
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + ": " + ShowValue(x[k])
		}
		s = "{" + strings.Join(parts, ", ") + "}"
	default:
		s = fmt.Sprint(x)
	}
	if utf8.RuneCountInString(s) > maxReadValue {
		r := []rune(s)
		s = string(r[:maxReadValue-1]) + "…"
	}
	return s
}
