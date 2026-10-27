// Package body inspects request bodies while they stream to the upstream:
// form and multipart field names, how many there are, how deeply they nest
// and how many headers each multipart part carries. Requests shaped to
// exhaust a backend's body parser (PHP2Shell, CVE-2026-109618 and
// CVE-2026-109619) are cut off before the upstream has received more than
// the limits allow, whatever the request line and headers look like.
package body

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Limits bound the shape of request bodies. Zero disables a limit.
type Limits struct {
	// Mode: enforce (default) cuts violating requests off, shadow only
	// records what would have been blocked, off skips inspection.
	Mode string `yaml:"mode"`
	// MaxSize bounds the whole body, also without a Content-Length.
	MaxSize Size `yaml:"max_size"`
	// MaxFormSize bounds the form data a backend keeps in memory: the whole
	// of a urlencoded body, the values of multipart fields (not the
	// contents of uploaded files).
	MaxFormSize Size `yaml:"max_form_size"`
	// MaxFields bounds the fields of a form, file parts included.
	MaxFields int `yaml:"max_fields"`
	// MaxFiles bounds the file parts of a multipart body, empty ones
	// included.
	MaxFiles int `yaml:"max_files"`
	// MaxDepth bounds the [ ] nesting of a field name (a[b][c]: 2).
	MaxDepth int `yaml:"max_depth"`
	// MaxPartHeaders bounds the header lines of one multipart part.
	MaxPartHeaders int `yaml:"max_part_headers"`
	// MaxNesting bounds how deeply JSON and XML documents nest.
	MaxNesting int `yaml:"max_nesting"`
	// AllowXMLDTD accepts XML with a document type declaration. Off,
	// <!DOCTYPE and <!ENTITY are refused: they carry XXE and entity
	// expansion, and API requests have no use for them.
	AllowXMLDTD bool `yaml:"allow_xml_dtd"`
	// DenyFields are names never accepted (case-insensitive): form fields
	// and any [ ] or . separated segment of them, JSON keys at any level,
	// XML element names.
	DenyFields []string `yaml:"deny_fields"`
	// Hosts override any of the above for a host ("files.example.com") or
	// a domain's subdomains ("*.example.com").
	Hosts map[string]yaml.Node `yaml:"hosts"`

	deny  map[string]bool
	hosts map[string]*Limits
}

// Modes.
const (
	Enforce = "enforce"
	Shadow  = "shadow"
	Off     = "off"
)

// DefaultLimits stay far above what browsers and API clients send, and
// below what it takes to exhaust a body parser: PHP's out-of-memory paths
// (PHP2Shell), the recursion of JSON and XML parsers. Denied by default:
// PHP_SESSION_UPLOAD_PROGRESS, the trigger of PHP2Shell's session upload
// progress variant (PHP advises turning the feature off even after
// patching), and __proto__, which pollutes JavaScript prototypes.
func DefaultLimits() Limits {
	return Limits{
		Mode:           Enforce,
		MaxFormSize:    16 << 20,
		MaxFields:      5000,
		MaxFiles:       100,
		MaxDepth:       16,
		MaxPartHeaders: 8,
		MaxNesting:     128,
		DenyFields:     []string{"PHP_SESSION_UPLOAD_PROGRESS", "__proto__"},
	}
}

// denied reports whether a name, or one of its [ ] or . separated
// segments, is in DenyFields.
func (l *Limits) denied(name string) bool {
	if len(l.deny) == 0 {
		return false
	}
	name = strings.ToLower(name)
	if l.deny[name] {
		return true
	}
	for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return r == '[' || r == ']' || r == '.' }) {
		if l.deny[seg] {
			return true
		}
	}
	return false
}

// Prepare validates the limits and resolves the host overrides.
func (l *Limits) Prepare() error {
	if err := l.prepare(); err != nil {
		return err
	}
	l.hosts = map[string]*Limits{}
	for host, node := range l.Hosts {
		key := strings.ToLower(strings.TrimSpace(host))
		if key == "" || strings.Contains(key[1:], "*") || (strings.HasPrefix(key, "*") && !strings.HasPrefix(key, "*.")) {
			return fmt.Errorf("hosts: %q: use a host name or *.domain", host)
		}
		o := *l
		o.Hosts, o.hosts = nil, nil
		// Re-encode the node so unknown keys are errors, like in the rest
		// of the configuration.
		data, err := yaml.Marshal(&node)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&o); err != nil {
			return fmt.Errorf("hosts: %s: %w", host, err)
		}
		if len(o.Hosts) > 0 {
			return fmt.Errorf("hosts: %s: hosts cannot nest", host)
		}
		if err := o.prepare(); err != nil {
			return fmt.Errorf("hosts: %s: %w", host, err)
		}
		l.hosts[key] = &o
	}
	return nil
}

func (l *Limits) prepare() error {
	switch l.Mode {
	case "":
		l.Mode = Enforce
	case Enforce, Shadow, Off:
	default:
		return fmt.Errorf("mode must be enforce, shadow or off, got %q", l.Mode)
	}
	if l.MaxSize < 0 || l.MaxFormSize < 0 || l.MaxFields < 0 || l.MaxFiles < 0 || l.MaxDepth < 0 || l.MaxPartHeaders < 0 || l.MaxNesting < 0 {
		return errors.New("limits cannot be negative")
	}
	l.deny = make(map[string]bool, len(l.DenyFields))
	for _, f := range l.DenyFields {
		l.deny[strings.ToLower(f)] = true
	}
	return nil
}

// For returns the limits for a request's Host: an exact match, else the
// closest *.domain, else l itself.
func (l *Limits) For(host string) *Limits {
	if len(l.hosts) == 0 {
		return l
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if o, ok := l.hosts[host]; ok {
		return o
	}
	for d := host; ; {
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			return l
		}
		if o, ok := l.hosts["*."+rest]; ok {
			return o
		}
		d = rest
	}
}

// Size is a number of bytes, written as a plain number or with a unit:
// 512k, 16M, 1G (powers of 1024; KB, KiB, MB, MiB and so on work too).
type Size int64

// UnmarshalYAML accepts numbers and sizes with units.
func (s *Size) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseSize(n.Value)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseSize parses a Size.
func ParseSize(v string) (Size, error) {
	t := strings.TrimSpace(v)
	i := len(t)
	for i > 0 && (t[i-1] < '0' || t[i-1] > '9') {
		i--
	}
	num, unit := t[:i], strings.ToLower(strings.TrimSpace(t[i:]))
	unit = strings.TrimSuffix(strings.TrimSuffix(unit, "b"), "i")
	shift := map[string]uint{"": 0, "k": 10, "m": 20, "g": 30}[unit]
	n, err := strconv.ParseInt(num, 10, 64)
	if _, ok := map[string]bool{"": true, "k": true, "m": true, "g": true}[unit]; !ok || err != nil || n < 0 || n > (1<<62)>>shift {
		return 0, fmt.Errorf("invalid size %q (e.g. 65536, 512k, 16M)", v)
	}
	return Size(n << shift), nil
}
