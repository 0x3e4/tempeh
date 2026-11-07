package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	b := hash12(strings.Join(ciphers, ","), len(ciphers) == 0)

	extsNoSNI := hexList(h.Extensions, func(v uint16) bool {
		return v == extServerName || v == extALPN
	})
	sort.Strings(extsNoSNI)
	cInput := strings.Join(extsNoSNI, ",")
	if sigs := hexList(h.SignatureAlgs, nil); len(sigs) > 0 {
		cInput += "_" + strings.Join(sigs, ",")
	}
	c := hash12(cInput, len(extsNoSNI) == 0)

	return a + "_" + b + "_" + c
}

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
