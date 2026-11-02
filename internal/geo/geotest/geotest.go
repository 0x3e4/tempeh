// Package geotest builds a tiny MaxMind-format database for tests, so no
// test needs a downloaded file.
package geotest

// MMDB returns an IPv4 database with two networks: 0.0.0.0/1 is US,
// 128.0.0.0/1 has only a registered country (DE).
func MMDB() []byte {
	str := func(s string) []byte { return append([]byte{2<<5 | byte(len(s))}, s...) }
	uint16v := func(v byte) []byte { return []byte{5<<5 | 1, v} }
	country := func(key, iso string) []byte {
		b := []byte{7<<5 | 1}
		b = append(b, str(key)...)
		b = append(b, 7<<5|1)
		b = append(b, str("iso_code")...)
		return append(b, str(iso)...)
	}
	us := country("country", "US")
	de := country("registered_country", "DE")
	data := append(append([]byte{}, us...), de...)

	// One node; a record past the node count points into the data section.
	const nodes = 1
	rec := func(off int) []byte { v := nodes + 16 + off; return []byte{byte(v >> 16), byte(v >> 8), byte(v)} }
	tree := append(rec(0), rec(len(us))...)

	meta := []byte{7<<5 | 6}
	meta = append(meta, str("node_count")...)
	meta = append(meta, 6<<5|1, nodes)
	meta = append(meta, str("record_size")...)
	meta = append(meta, uint16v(24)...)
	meta = append(meta, str("ip_version")...)
	meta = append(meta, uint16v(4)...)
	meta = append(meta, str("database_type")...)
	meta = append(meta, str("Test-Country")...)
	meta = append(meta, str("binary_format_major_version")...)
	meta = append(meta, uint16v(2)...)
	meta = append(meta, str("binary_format_minor_version")...)
	meta = append(meta, 5<<5|0)

	var file []byte
	file = append(file, tree...)
	file = append(file, make([]byte, 16)...)
	file = append(file, data...)
	file = append(file, "\xab\xcd\xefMaxMind.com"...)
	return append(file, meta...)
}

// ASN returns an IPv4 database where all of 0.0.0.0/1 is AS24940 Hetzner.
func ASN() []byte {
	str := func(s string) []byte {
		if len(s) >= 29 { // longer strings carry their length in a byte of its own
			return append([]byte{2<<5 | 29, byte(len(s) - 29)}, s...)
		}
		return append([]byte{2<<5 | byte(len(s))}, s...)
	}
	uint16v := func(v byte) []byte { return []byte{5<<5 | 1, v} }
	org := "Hetzner Online GmbH"
	rec := []byte{7<<5 | 2}
	rec = append(rec, str("autonomous_system_number")...)
	rec = append(rec, 6<<5|2, 24940>>8, 24940&0xff)
	rec = append(rec, str("autonomous_system_organization")...)
	rec = append(rec, 2<<5|byte(len(org)))
	rec = append(rec, org...)

	const nodes = 1
	v := nodes + 16
	tree := []byte{byte(v >> 16), byte(v >> 8), byte(v), 0, 0, nodes}

	meta := []byte{7<<5 | 6}
	meta = append(meta, str("node_count")...)
	meta = append(meta, 6<<5|1, nodes)
	meta = append(meta, str("record_size")...)
	meta = append(meta, uint16v(24)...)
	meta = append(meta, str("ip_version")...)
	meta = append(meta, uint16v(4)...)
	meta = append(meta, str("database_type")...)
	meta = append(meta, str("Test-ASN")...)
	meta = append(meta, str("binary_format_major_version")...)
	meta = append(meta, uint16v(2)...)
	meta = append(meta, str("binary_format_minor_version")...)
	meta = append(meta, 5<<5|0)

	var file []byte
	file = append(file, tree...)
	file = append(file, make([]byte, 16)...)
	file = append(file, rec...)
	file = append(file, "\xab\xcd\xefMaxMind.com"...)
	return append(file, meta...)
}
