package verify

import (
	"strings"
	"testing"
)

func serializeDictionary(d []sfMember) string {
	parts := make([]string, len(d))
	for i, m := range d {
		if !m.isList && m.item.val == true {
			parts[i] = m.key + serializeParams(m.item.params)
		} else {
			parts[i] = m.key + "=" + serializeMember(m)
		}
	}
	return strings.Join(parts, ", ")
}

// FuzzStructuredFields: the Signature-Input and Signature headers of a
// request parse without a panic, and what parses serializes to a form
// that parses back to itself. The signature base is built from that
// serialization: if it changed on the way, a valid signature would fail,
// or the base would not say what the client signed.
func FuzzStructuredFields(f *testing.F) {
	for _, s := range []string{
		`sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`,
		`sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:`,
		`sig1=("@authority" "signature-agent";key="a");created=1;keyid="k";tag="web-bot-auth", sig2=?0, x=tok;p=1.5`,
		`a=-12.345, b="q\"\\", c=*tok/x:y, d;e, f=()`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if it, err := parseItem(s); err == nil {
			once := serializeItem(it)
			again, err := parseItem(once)
			if err != nil || serializeItem(again) != once {
				t.Fatalf("item %q serializes to %q, which parses to %v %v", s, once, again, err)
			}
		}
		d, err := parseDictionary(s)
		if err != nil {
			return
		}
		once := serializeDictionary(d)
		again, err := parseDictionary(once)
		if err != nil || serializeDictionary(again) != once {
			t.Fatalf("dictionary %q serializes to %q, which parses back as %q (%v)", s, once, serializeDictionary(again), err)
		}
	})
}
