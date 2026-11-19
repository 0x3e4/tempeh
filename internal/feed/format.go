package feed

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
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
	skipped int
}

func (c *collector) add(v string) error {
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
	if len(c.out) == 0 {
		if c.skipped > 0 {
			return nil, fmt.Errorf("no addresses in it (%d values that are none: domains, perhaps)", c.skipped)
		}
		return nil, errors.New("no addresses in it")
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
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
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

// parseCSV reads a CSV list. The header may be the first row or a comment
// above the data (abuse.ch writes "# "first_seen_utc","ioc_id",..."); a
// column given as a number needs none.
func parseCSV(data []byte, f Format) ([]netip.Prefix, error) {
	col := -1
	if n, err := strconv.Atoi(f.Column); err == nil {
		if n < 1 {
			return nil, errors.New("column: a number from 1")
		}
		col = n - 1
	}
	var header []string
	where := map[int]string{}
	resolve := func(h []string) bool {
		if col < 0 && index(h, f.Column) < 0 {
			return false
		}
		for k := range f.Where {
			if index(h, k) < 0 {
				return false
			}
		}
		header = h
		return true
	}
	c := &collector{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		comment := strings.HasPrefix(line, "#")
		if comment {
			line = strings.TrimSpace(strings.TrimLeft(line, "#"))
		}
		fields, err := csvFields(line)
		if err != nil || len(fields) == 0 {
			continue
		}
		if header == nil && (col < 0 || len(f.Where) > 0) {
			if resolve(fields) {
				if col < 0 {
					col = index(header, f.Column)
				}
				for k, v := range f.Where {
					where[index(header, k)] = strings.TrimSpace(v)
				}
			}
			continue // a header, or a comment or row before one
		}
		if comment {
			continue
		}
		if col >= len(fields) {
			continue
		}
		ok := true
		for i, v := range where {
			if i >= len(fields) || !strings.EqualFold(strings.TrimSpace(fields[i]), v) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if err := c.add(fields[col]); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if col < 0 || len(f.Where) > 0 && header == nil {
		return nil, fmt.Errorf("no header names the column %s and those of where", f.Column)
	}
	return c.done()
}

// field is v's field at path (a.b), as a string.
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
	case float64, bool:
		return fmt.Sprint(x), true
	}
	return "", false
}

// parseJSON reads a JSON list: an array of objects, or an object holding
// one under items.
func parseJSON(data []byte, f Format) ([]netip.Prefix, error) {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	doc = numbers(doc)
	if f.Items != "" {
		m, ok := doc.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("items %s: the list is no object", f.Items)
		}
		doc = m[f.Items]
	}
	items, ok := doc.([]any)
	if !ok {
		return nil, errors.New("no array of objects in it (items names the field that holds one)")
	}
	c := &collector{}
	for _, it := range items {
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
		}
	}
	return c.done()
}

// numbers turns json.Number into float64 for field, deep.
func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = numbers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = numbers(e)
		}
	}
	return v
}
