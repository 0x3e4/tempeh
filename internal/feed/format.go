package feed

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Format says how to read a list that is not one address a line: a column
// of a CSV file, or a field of the objects of a JSON one, with only the
// rows whose other columns hold certain values (ThreatFox's ioc_type
// "ip:port"). Values may be an address, a prefix, an address with a port
// (192.0.2.1:443, [2001:db8::1]:443), or a URL whose host is an address
// (URLhaus); others (a domain) are skipped.
type Format struct {
	Kind   string            // "", lines; csv; json
	Column string            // csv: a header's name or a number from 1; json: a field, a.b for one inside
	Items  string            // json: the field that holds the list, for an object around it
	Where  map[string]string // column: value, compared without regard to case
}

// Check validates a format.
func (f Format) Check() error {
	switch f.Kind {
	case "", "lines":
		if f.Column != "" || f.Items != "" || len(f.Where) > 0 {
			return errors.New("column, items and where go with format: csv or json")
		}
		return nil
	case "csv", "json":
	default:
		return fmt.Errorf("format %q: lines, csv or json", f.Kind)
	}
	if strings.TrimSpace(f.Column) == "" {
		return fmt.Errorf("format %s: column names what holds the address", f.Kind)
	}
	if f.Items != "" && f.Kind != "json" {
		return errors.New("items goes with format: json")
	}
	if len(f.Where) > 8 {
		return errors.New("where: 8 columns at most")
	}
	for k := range f.Where {
		if strings.TrimSpace(k) == "" {
			return errors.New("where: a column's name")
		}
	}
	return nil
}

// ParseFormat reads data as f says.
//
// A list may be empty when it is one by its shape: comments only, a header
// with no rows (or none that where keeps), an empty array. Anything else
// without a single address is refused (an error page, a wrong column), and
// the last good copy stays.
func ParseFormat(data []byte, f Format) ([]netip.Prefix, error) {
	switch f.Kind {
	case "csv":
		return parseCSV(data, f)
	case "json":
		return parseJSON(data, f)
	}
	return Parse(bytes.NewReader(data))
}

// collector checks and gathers the addresses of a structured list.
type collector struct {
	out     []netip.Prefix
	matched int // rows where kept
	skipped int // of those, values that are no address
}

func (c *collector) add(v string) error {
	c.matched++
	p, ok := Value(v)
	if !ok {
		c.skipped++
		return nil
	}
	if p.Addr().Is4() && p.Bits() < minBits4 || p.Addr().Is6() && p.Bits() < minBits6 {
		return fmt.Errorf("%s is wider than /%d (IPv4) or /%d (IPv6)", p, minBits4, minBits6)
	}
	if len(c.out) == maxEntries {
		return fmt.Errorf("more than %d entries", maxEntries)
	}
	c.out = append(c.out, p)
	return nil
}

func (c *collector) done() ([]netip.Prefix, error) {
	if len(c.out) == 0 && c.matched > 0 {
		return nil, fmt.Errorf("no addresses in it (%d values that are none: domains, perhaps, or the wrong column)", c.skipped)
	}
	return c.out, nil
}

// Value reads one value as an address or prefix: also with a port, in
// brackets, or as the host of a URL.
func Value(v string) (netip.Prefix, bool) {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if v == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil {
			return netip.Prefix{}, false
		}
		v = u.Hostname()
	}
	if p, err := netip.ParsePrefix(v); err == nil {
		return p, true
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		if a, err := netip.ParseAddr(h); err == nil && a.Zone() == "" {
			a = a.Unmap()
			return netip.PrefixFrom(a, a.BitLen()), true
		}
	}
	return netip.Prefix{}, false
}

func csvFields(line string) ([]string, error) {
	r := csv.NewReader(strings.NewReader(line))
	r.LazyQuotes, r.FieldsPerRecord, r.TrimLeadingSpace = true, -1, true
	return r.Read()
}

func index(header []string, name string) int {
	for i, h := range header {
		if strings.EqualFold(strings.TrimSpace(h), strings.TrimSpace(name)) {
			return i
		}
	}
	return -1
}

// maxHeaderLines bounds how far down a CSV list its header is looked for.
const maxHeaderLines = 100

// parseCSV reads a CSV list. The header may be the first row or a comment
// above the data (abuse.ch writes "# "first_seen_utc","ioc_id",..."); a
// column given as a number needs none. The header is looked for line by
// line; the rows after it go through one reader, as one stream.
func parseCSV(data []byte, f Format) ([]netip.Prefix, error) {
	col := -1
	if n, err := strconv.Atoi(strings.TrimSpace(f.Column)); err == nil {
		if n < 1 {
			return nil, errors.New("column: a number from 1")
		}
		col = n - 1
	}
	where := map[int]string{}
	rest := data
	headed := col < 0 || len(f.Where) > 0 // a header names the columns
	if headed {
		var header []string
		for lines := 0; len(rest) > 0 && header == nil; lines++ {
			if lines == maxHeaderLines {
				break
			}
			line := rest
			if i := bytes.IndexByte(rest, '\n'); i >= 0 {
				line, rest = rest[:i], rest[i+1:]
			} else {
				rest = nil
			}
			t := strings.TrimSpace(string(line))
			if t = strings.TrimSpace(strings.TrimLeft(t, "#")); t == "" {
				continue
			}
			fields, err := csvFields(t)
			if err != nil || col < 0 && index(fields, f.Column) < 0 {
				continue // a banner, a comment, or a row before the header
			}
			ok := true
			for k := range f.Where {
				ok = ok && index(fields, k) >= 0
			}
			if ok {
				header = fields
			}
		}
		if header == nil {
			return nil, fmt.Errorf("no header names the column %s and those of where", f.Column)
		}
		if col < 0 {
			col = index(header, f.Column)
		}
		for k, v := range f.Where {
			where[index(header, k)] = strings.TrimSpace(v)
		}
	}
	r := csv.NewReader(bytes.NewReader(rest))
	r.Comment, r.LazyQuotes, r.FieldsPerRecord, r.TrimLeadingSpace, r.ReuseRecord = '#', true, -1, true, true
	c := &collector{}
	rows, bad := 0, 0
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		var pe *csv.ParseError
		if errors.As(err, &pe) {
			if bad++; bad > 1000 {
				return nil, fmt.Errorf("not CSV: %w", err)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		rows++
		if col >= len(rec) {
			continue
		}
		ok := true
		for i, v := range where {
			if i >= len(rec) || !strings.EqualFold(strings.TrimSpace(rec[i]), v) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if err := c.add(rec[col]); err != nil {
			return nil, err
		}
	}
	if !headed && rows == 0 {
		return nil, errors.New("no rows in it") // without a header, nothing says it is a list
	}
	return c.done()
}

// field is v's field at path (a.b), as a string: a number as the list
// writes it, so where compares 1000000 as 1000000.
func field(v any, path string) (string, bool) {
	for _, part := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return "", false
		}
		if v, ok = m[part]; !ok {
			return "", false
		}
	}
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

// maxItems bounds the objects of a JSON list, kept or not.
const maxItems = 2 * maxEntries

// parseJSON reads a JSON list as a stream: an array of objects, or an
// object holding one under items. One object at a time is decoded, so a
// large list costs about its own size, not many times it.
func parseJSON(data []byte, f Format) ([]netip.Prefix, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	if f.Items != "" {
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return nil, fmt.Errorf("items %s: the list is no object", f.Items)
		}
		found := false
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("not JSON: %w", err)
			}
			if name, _ := k.(string); name == f.Items {
				found = true
				break
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("not JSON: %w", err)
			}
		}
		if !found {
			return nil, fmt.Errorf("items %s: no such field", f.Items)
		}
		if tok, err = dec.Token(); err != nil {
			return nil, fmt.Errorf("not JSON: %w", err)
		}
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("no array of objects in it (items names the field that holds one)")
	}
	c := &collector{}
	for n := 0; dec.More(); n++ {
		if n == maxItems {
			return nil, fmt.Errorf("more than %d items", maxItems)
		}
		var it any
		if err := dec.Decode(&it); err != nil {
			return nil, fmt.Errorf("not JSON: %w", err)
		}
		ok := true
		for k, want := range f.Where {
			got, has := field(it, k)
			if !has || !strings.EqualFold(strings.TrimSpace(got), strings.TrimSpace(want)) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if v, has := field(it, f.Column); has {
			if err := c.add(v); err != nil {
				return nil, err
			}
		} else {
			c.matched++
			c.skipped++
		}
	}
	if _, err := dec.Token(); err != nil { // the array's end
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	return c.done()
}

// lineScanner is the scanner the line format reads with: lines up to 1 MiB.
func lineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	return sc
}
