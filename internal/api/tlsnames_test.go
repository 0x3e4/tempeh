package api

import "testing"

func TestTLSNames(t *testing.T) {
	e := setup(t)
	var got struct {
		Ciphers    map[string]string `json:"ciphers"`
		Weak       []string          `json:"weak"`
		Extensions map[string]string `json:"extensions"`
		SigAlgs    map[string]string `json:"sig_algs"`
	}
	if code := e.call("GET", "/v1/tls/names", "reader", nil, &got); code != 200 || got.Ciphers["1301"] != "TLS_AES_128_GCM_SHA256" ||
		len(got.Weak) == 0 || got.Extensions["002b"] != "supported_versions" || got.SigAlgs["0804"] != "rsa_pss_rsae_sha256" {
		t.Fatalf("%d %+v", code, got)
	}
}
