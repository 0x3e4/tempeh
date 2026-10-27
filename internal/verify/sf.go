package verify

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// A minimal parser and serializer for the structured fields (RFC 9651)
// that HTTP message signatures use: dictionaries, inner lists, items and
// parameters. Serialization is canonical, which is what the signature base
// needs.

type sfToken string

type sfParam struct {
	key string
	val any // string, sfToken, int64, float64, []byte or bool
}

type sfItem struct {
	val    any
	params []sfParam
}

type sfMember struct {
	key    string
	list   []sfItem // the inner list, when isList
	item   sfItem
	isList bool
	params []sfParam // of the inner list
}

func (it sfItem) param(key string) (any, bool) { return paramOf(it.params, key) }
func (m sfMember) param(key string) (any, bool) {
	if m.isList {
		return paramOf(m.params, key)
	}
	return m.item.param(key)
}

func paramOf(ps []sfParam, key string) (any, bool) {
	for _, p := range ps {
		if p.key == key {
			return p.val, true
		}
	}
	return nil, false
}

var errSF = errors.New("malformed structured field")

type sfParser struct {
	s string
	i int
}

func (p *sfParser) skipSP() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func (p *sfParser) skipOWS() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *sfParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

// parseDictionary parses a Dictionary header value.
func parseDictionary(s string) ([]sfMember, error) {
	p := &sfParser{s: strings.TrimSpace(s)}
	var out []sfMember
	for p.i < len(p.s) {
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		m := sfMember{key: key}
		if p.peek() == '=' {
			p.i++
			if p.peek() == '(' {
				m.isList = true
				if m.list, m.params, err = p.innerList(); err != nil {
					return nil, err
				}
			} else if m.item, err = p.item(); err != nil {
				return nil, err
			}
		} else {
			m.item.val = true
			if m.item.params, err = p.params(); err != nil {
				return nil, err
			}
		}
		out = append(out, m)
		p.skipOWS()
		if p.i == len(p.s) {
			break
		}
		if p.peek() != ',' {
			return nil, errSF
		}
		p.i++
		p.skipOWS()
		if p.i == len(p.s) {
			return nil, errSF // trailing comma
		}
	}
	return out, nil
}

// parseItem parses an Item header value.
func parseItem(s string) (sfItem, error) {
	p := &sfParser{s: strings.TrimSpace(s)}
	it, err := p.item()
	if err == nil && p.i != len(p.s) {
		err = errSF
	}
	return it, err
}

func (p *sfParser) key() (string, error) {
	start := p.i
	if c := p.peek(); !(c >= 'a' && c <= 'z' || c == '*') {
		return "", errSF
	}
	p.i++
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '*' {
			p.i++
			continue
		}
		break
	}
	return p.s[start:p.i], nil
}

func (p *sfParser) innerList() ([]sfItem, []sfParam, error) {
	p.i++ // (
	var items []sfItem
	for {
		p.skipSP()
		if p.peek() == ')' {
			p.i++
			ps, err := p.params()
			return items, ps, err
		}
		it, err := p.item()
		if err != nil {
			return nil, nil, err
		}
		items = append(items, it)
		if c := p.peek(); c != ' ' && c != ')' {
			return nil, nil, errSF
		}
	}
}

func (p *sfParser) item() (sfItem, error) {
	v, err := p.bare()
	if err != nil {
		return sfItem{}, err
	}
	ps, err := p.params()
	return sfItem{val: v, params: ps}, err
}

func (p *sfParser) params() ([]sfParam, error) {
	var out []sfParam
	for p.peek() == ';' {
		p.i++
		p.skipSP()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		var v any = true
		if p.peek() == '=' {
			p.i++
			if v, err = p.bare(); err != nil {
				return nil, err
			}
		}
		out = append(out, sfParam{k, v})
	}
	return out, nil
}

func (p *sfParser) bare() (any, error) {
	c := p.peek()
	switch {
	case c == '-' || c >= '0' && c <= '9':
		start := p.i
		p.i++
		for p.i < len(p.s) && (p.s[p.i] >= '0' && p.s[p.i] <= '9' || p.s[p.i] == '.') {
			p.i++
		}
		num := p.s[start:p.i]
		if strings.Contains(num, ".") {
			f, err := strconv.ParseFloat(num, 64)
			if err != nil {
				return nil, errSF
			}
			return f, nil
		}
		if len(strings.TrimPrefix(num, "-")) > 15 {
			return nil, errSF
		}
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			return nil, errSF
		}
		return n, nil
	case c == '"':
		p.i++
		var b strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			p.i++
			switch {
			case c == '\\':
				if p.i == len(p.s) || p.s[p.i] != '"' && p.s[p.i] != '\\' {
					return nil, errSF
				}
				b.WriteByte(p.s[p.i])
				p.i++
			case c == '"':
				return b.String(), nil
			case c < 0x20 || c > 0x7e:
				return nil, errSF
			default:
				b.WriteByte(c)
			}
		}
		return nil, errSF
	case c == ':':
		end := strings.IndexByte(p.s[p.i+1:], ':')
		if end < 0 {
			return nil, errSF
		}
		b, err := base64.StdEncoding.DecodeString(p.s[p.i+1 : p.i+1+end])
		if err != nil {
			return nil, errSF
		}
		p.i += end + 2
		return b, nil
	case c == '?':
		if p.i+1 < len(p.s) && (p.s[p.i+1] == '0' || p.s[p.i+1] == '1') {
			p.i += 2
			return p.s[p.i-1] == '1', nil
		}
		return nil, errSF
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '*':
		start := p.i
		for p.i < len(p.s) && strings.IndexByte(":/!#$%&'*+-.^_`|~", p.s[p.i]) >= 0 ||
			p.i < len(p.s) && (p.s[p.i] >= 'a' && p.s[p.i] <= 'z' || p.s[p.i] >= 'A' && p.s[p.i] <= 'Z' || p.s[p.i] >= '0' && p.s[p.i] <= '9') {
			p.i++
		}
		return sfToken(p.s[start:p.i]), nil
	}
	return nil, errSF
}

func serializeBare(v any) string {
	switch v := v.(type) {
	case string:
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
	case sfToken:
		return string(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		s := strconv.FormatFloat(v, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s
	case []byte:
		return ":" + base64.StdEncoding.EncodeToString(v) + ":"
	case bool:
		if v {
			return "?1"
		}
		return "?0"
	}
	return ""
}

func serializeParams(ps []sfParam) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(";" + p.key)
		if p.val != true {
			b.WriteString("=" + serializeBare(p.val))
		}
	}
	return b.String()
}

func serializeItem(it sfItem) string { return serializeBare(it.val) + serializeParams(it.params) }

func serializeInnerList(items []sfItem, params []sfParam) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = serializeItem(it)
	}
	return "(" + strings.Join(parts, " ") + ")" + serializeParams(params)
}

func serializeMember(m sfMember) string {
	if m.isList {
		return serializeInnerList(m.list, m.params)
	}
	return serializeItem(m.item)
}
