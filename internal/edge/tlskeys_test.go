package edge

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/stats"
)

func TestTLSKeys(t *testing.T) {
	var o stats.Observation
	TLSKeys(&o, &engine.TLSInfo{Present: true, JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", ALPN: "h2",
		JA4R: "t13d1516h2_1301,beef,c02f_0005_0403"})
	if o.TLSVersion != "t13" || o.ALPN != "h2" || o.CipherHash != "8daaf6152771" || o.ExtensionHash != "e5627efa2ab1" ||
		len(o.Ciphers) != 3 || o.Ciphers[0] != "TLS_AES_128_GCM_SHA256" || o.Ciphers[1] != "other" {
		t.Fatalf("%+v", o)
	}
	// From a proxy's header: the JA4 only, ALPN as alpnFromJA4 reads it.
	for ja4, alpn := range map[string]string{"t12i0705h1_aaaaaaaaaaaa_bbbbbbbbbbbb": "http/1.1", "q13d0310h3_aaaaaaaaaaaa_bbbbbbbbbbbb": "h3",
		"t12i070500_aaaaaaaaaaaa_bbbbbbbbbbbb": "none", "t13d1516x9_aaaaaaaaaaaa_bbbbbbbbbbbb": "other"} {
		o = stats.Observation{}
		TLSKeys(&o, &engine.TLSInfo{Present: true, Source: "header", JA4: ja4, ALPN: alpnFromJA4(ja4)})
		if o.ALPN != alpn || o.Ciphers != nil || o.TLSVersion != ja4[:3] {
			t.Errorf("header %s: %+v, want ALPN %s", ja4, o, alpn)
		}
	}
	// Not a JA4, or no TLS: nothing counted.
	for _, tls := range []engine.TLSInfo{{Present: true, JA4: "<script>"}, {}} {
		o = stats.Observation{}
		TLSKeys(&o, &tls)
		if o.TLSVersion != "" || o.CipherHash != "" || o.ALPN != "" {
			t.Errorf("%+v: %+v", tls, o)
		}
	}
}
