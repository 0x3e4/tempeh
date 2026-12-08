package edge

import (
	"cmp"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/stats"
)

// tlsVersions are the versions a JA4 names, as its second and third
// characters write them (fingerprint.VersionName).
var tlsVersions = map[string]bool{"13": true, "12": true, "11": true, "10": true, "s3": true, "s2": true, "d1": true, "d2": true, "d3": true}

// TLSKeys sets what the stats count of a request's TLS: the protocol and
// version and the cipher and extension hashes from its JA4 (also one a
// proxy sent), its first protocol, and the cipher suites of its raw hello
// by name, one not known as "other". The version is the JA4's first three
// characters, t13 for TLS 1.3 over TCP, q13 over QUIC: the search finds it
// as ja4:t13*. Nothing for a request without TLS, or with a JA4 that is
// not one. And the key exchange agreed, where tempeh ended TLS itself.
func TLSKeys(o *stats.Observation, t *engine.TLSInfo) {
	if t.Present && t.Group != "" {
		o.TLSGroup, o.TLSPQ, o.TLSPQOffered = t.Group, t.PQ, t.PQOffered || t.PQ
	}
	if !t.Present || !ja4Format.MatchString(t.JA4) {
		return
	}
	o.TLSVersion = "other"
	if tlsVersions[t.JA4[1:3]] {
		o.TLSVersion = t.JA4[:3]
	}
	o.CipherHash, o.ExtensionHash = t.JA4[11:23], t.JA4[24:]
	// No ALPN known: none offered when the JA4 says so (00), else one a
	// proxy's JA4 names by code only.
	switch {
	case t.ALPN != "":
		o.ALPN = t.ALPN
	case t.JA4[8:10] == "00":
		o.ALPN = "none"
	default:
		o.ALPN = "other"
	}
	if raw, ok := fingerprint.ParseJA4R(t.JA4R); ok {
		o.Ciphers = make([]string, 0, len(raw.Ciphers))
		for _, c := range raw.Ciphers {
			o.Ciphers = append(o.Ciphers, cmp.Or(fingerprint.HexName(c), "other"))
		}
	}
}
