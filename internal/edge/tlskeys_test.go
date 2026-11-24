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
	// From a proxy's header: the JA4 only, no ALPN said.
	o = stats.Observation{}
	TLSKeys(&o, &engine.TLSInfo{Present: true, Source: "header", JA4: "t12i0705h1_aaaaaaaaaaaa_bbbbbbbbbbbb"})
	if o.TLSVersion != "t12" || o.ALPN != "none" || o.Ciphers != nil {
		t.Fatalf("header: %+v", o)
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
