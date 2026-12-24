package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// JA4 computes the JA4 TLS client fingerprint (https://github.com/FoxIO-LLC/ja4,
// BSD 3-Clause) for a ClientHello received over TCP.
//
// Format: <a>_<b>_<c>, e.g. t13d1516h2_8daaf6152771_e5627efa2ab1
//
//	a: protocol, TLS version, SNI present (d) or not (i), cipher count,
//	   extension count, first and last character of the first ALPN value
//	b: truncated SHA-256 of the sorted cipher list
//	c: truncated SHA-256 of the sorted extension list (without SNI and ALPN)
//	   followed by the signature algorithms in the order sent
func JA4(h *ClientHello) string {
	p := ja4Of(h)
	return p.a + "_" + hash12(p.ciphers, p.noCiphers) + "_" + hash12(p.cInput, p.noExts)
}

// JA4R is the JA4's raw form (JA4_r in FoxIO's terms), what its hashes are
// taken of: a, the cipher suites sorted, the extensions sorted without
// SNI and ALPN, and the signature algorithms in the order sent, as 4-digit
// hex, GREASE left out:
//
//	t13d1516h2_002f,0035,...,cca9_0005,000a,...,ff01_0403,0804,...
//
// Without signature algorithms the last part is not there. Empty when it
// would be longer than MaxJA4R: a hello that offers hundreds of values is
// not kept whole, its JA4 says what it is.
func JA4R(h *ClientHello) string {
	p := ja4Of(h)
	s := p.a + "_" + p.ciphers + "_" + p.cInput
	if len(s) > MaxJA4R {
		return ""
	}
	return s
}

// MaxJA4R bounds the raw form kept with a decision. A browser's is about
// 250 bytes.
const MaxJA4R = 1024

type ja4Input struct {
	a, ciphers, cInput string
	noCiphers, noExts  bool
}

func ja4Of(h *ClientHello) ja4Input {
	ciphers := hexList(h.CipherSuites, nil)
	exts := hexList(h.Extensions, nil)

	sni := "i"
	if h.ServerName != "" {
		sni = "d"
	}
	proto := "t"
	if h.QUIC {
		proto = "q"
	}
	a := fmt.Sprintf("%s%s%s%02d%02d%s", proto, tlsVersion(h), sni,
		min(len(ciphers), 99), min(len(exts), 99), alpnCode(h.ALPN))

	sort.Strings(ciphers)
	extsNoSNI := hexList(h.Extensions, func(v uint16) bool {
		return v == extServerName || v == extALPN
	})
	sort.Strings(extsNoSNI)
	cInput := strings.Join(extsNoSNI, ",")
	if sigs := hexList(h.SignatureAlgs, nil); len(sigs) > 0 {
		cInput += "_" + strings.Join(sigs, ",")
	}
	return ja4Input{a: a, ciphers: strings.Join(ciphers, ","), cInput: cInput, noCiphers: len(ciphers) == 0, noExts: len(extsNoSNI) == 0}
}

// Stable is what of a JA4 stays the same for one browser over one transport:
// the protocol, the TLS version and the cipher suites it offers. The
// extensions do not: a resumed session adds pre_shared_key, and a WebSocket
// offers another ALPN and leaves out more. A JA4 of another form (from a
// proxy's header) stays as it is.
func Stable(ja4 string) string {
	a, rest, ok := strings.Cut(ja4, "_")
	b, _, _ := strings.Cut(rest, "_")
	if !ok || len(a) != 10 || b == "" {
		return ja4
	}
	return a[:3] + a[4:6] + "_" + b
}

// Software is what one browser's hellos over one transport have in common,
// and a script's do not have only because it offers the same cipher suites:
// over QUIC there are but three to offer. It is Stable and, where tempeh
// read the hello itself (raw is its JA4R, grease whether it sent GREASE),
// the signature algorithms and the record size limit (001c). A resumed
// session and a WebSocket change none of them. Other extensions they do:
// Firefox leaves out certificate compression (001b) as it resumes.
func Software(ja4, raw string, grease bool) string {
	parts := strings.Split(raw, "_")
	if len(parts) < 3 {
		return Stable(ja4)
	}
	sigs := ""
	if len(parts) > 3 {
		sigs = parts[3]
	}
	return fmt.Sprintf("%s_%s_%t_%t", Stable(ja4), sigs, grease, slices.Contains(strings.Split(parts[2], ","), "001c"))
}

// OverQUIC says whether a JA4 is of a hello over QUIC (HTTP/3). A browser
// offers other cipher suites there than over TCP, and takes HTTP/3 up in the
// middle of a visit, so what is compared is compared per transport.
func OverQUIC(ja4 string) bool { return strings.HasPrefix(ja4, "q") }

// hexList renders values as 4-char lowercase hex, skipping GREASE values and
// anything matched by skip.
func hexList(vals []uint16, skip func(uint16) bool) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if IsGREASE(v) || (skip != nil && skip(v)) {
			continue
		}
		out = append(out, fmt.Sprintf("%04x", v))
	}
	return out
}

func hash12(s string, empty bool) string {
	if empty {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func tlsVersion(h *ClientHello) string {
	v := h.LegacyVersion
	var best uint16
	for _, sv := range h.SupportedVersions {
		if !IsGREASE(sv) && sv > best {
			best = sv
		}
	}
	if best != 0 {
		v = best
	}
	return VersionName(v)
}

// VersionName maps a TLS protocol version to its JA4 two-character code.
func VersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0200:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func alpnCode(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	p := alpn[0]
	first, last := p[0], p[len(p)-1]
	if !isAlnum(first) || !isAlnum(last) {
		hx := hex.EncodeToString([]byte(p))
		return string(hx[0]) + string(hx[len(hx)-1])
	}
	return string(first) + string(last)
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
