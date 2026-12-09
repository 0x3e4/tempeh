package fingerprint

import "crypto/tls"

// FromInfo is the ClientHello crypto/tls read for a QUIC handshake, where
// tempeh never sees the raw bytes (they arrive encrypted in Initial
// packets, and quic-go hands crypto/tls the plaintext). Since Go 1.24
// ClientHelloInfo has the extensions in order, which is all JA4 needs.
func FromInfo(hi *tls.ClientHelloInfo, quic bool) *ClientHello {
	h := &ClientHello{
		LegacyVersion:     tls.VersionTLS12, // what TLS 1.3 hellos carry
		QUIC:              quic,
		CipherSuites:      append([]uint16(nil), hi.CipherSuites...),
		Extensions:        append([]uint16(nil), hi.Extensions...),
		ServerName:        hi.ServerName,
		ALPN:              append([]string(nil), hi.SupportedProtos...),
		SupportedVersions: append([]uint16(nil), hi.SupportedVersions...),
	}
	for _, s := range hi.SignatureSchemes {
		h.SignatureAlgs = append(h.SignatureAlgs, uint16(s))
	}
	// The groups it offers (supported_groups), bounded as the TCP parser
	// bounds them: what tls.pq_offered reads (OffersPostQuantum).
	for _, g := range hi.SupportedCurves[:min(len(hi.SupportedCurves), maxGroups)] {
		h.Groups = append(h.Groups, uint16(g))
	}
	return h
}
