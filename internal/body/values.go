package body

import (
	"bytes"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/engine"
)

// maxKeyLevels is how deep the key a JSON value is under is known: values
// below are named by the last key above, and a password's there is not
// told. limits.body.max_nesting refuses such a body unless it is raised.
const maxKeyLevels = 128

// valueBytes takes the next bytes of the current value, as sent.
func (in *Inspector) valueBytes(b []byte) {
	if !in.values || in.found.Done() {
		return
	}
	if room := engine.MaxRawInput - len(in.val); len(b) > room {
		b = b[:room]
	}
	in.val = append(in.val, b...)
}

// endValue checks the current value and drops it.
func (in *Inspector) endValue() {
	in.inScalar = false
	if len(in.val) == 0 {
		return
	}
	switch raw := in.val; in.kind {
	case form:
		in.found.Encoded(in.valName, string(raw))
	case multipart:
		// The CR before the boundary is not the value's, and would hide an
		// attack that ends in a comment (admin'--).
		in.found.Value(in.valName, string(bytes.TrimSuffix(raw, []byte{'\r'})))
	case jsonKind:
		if in.secret == 0 {
			in.found.Value(in.key(), unescapeJSON(raw))
		}
	}
	in.val = in.val[:0]
}

func (in *Inspector) stopValues() {
	if !in.values {
		return
	}
	switch in.kind {
	case form:
		if in.inValue {
			in.endValue()
		}
	case multipart:
		if in.state == stContent && in.isValue {
			b := in.buf // held back, as it could be a boundary
			if in.lead && len(b) > 0 {
				b = b[1:]
			}
			in.valueBytes(b)
			in.endValue()
		}
	case jsonKind:
		if in.inScalar {
			in.endValue()
		}
	}
	in.values, in.val, in.keys = false, nil, nil
}

// unescapeJSON is what a JSON string holds, from what is between its
// quotes. It never fails: an escape that is none, or cut off, stays as it
// is, where json.Unmarshal would refuse the string and a stray line break
// in one, which lenient parsers take, would hide it.
func unescapeJSON(raw []byte) string {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' || i+1 == len(raw) {
			out = append(out, c)
			continue
		}
		i++
		switch raw[i] {
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'u':
			r, ok := hex4(raw[i+1:])
			if !ok {
				out = append(out, '\\', 'u')
				continue
			}
			i += 4
			if utf16.IsSurrogate(r) && i+2 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
				if low, ok := hex4(raw[i+3:]); ok && utf16.DecodeRune(r, low) != utf8.RuneError {
					r = utf16.DecodeRune(r, low)
					i += 6
				}
			}
			out = utf8.AppendRune(out, r) // a lone surrogate as U+FFFD
		default: // \" \\ \/, and what is no escape
			out = append(out, raw[i])
		}
	}
	return string(out)
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[:4]), 16, 32)
	return rune(n), err == nil
}
