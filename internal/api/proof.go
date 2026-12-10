package api

import (
	"net/http"
)

// ForgotProof answers DELETE /v1/proxy_proof/{proxy}/seen.
type ForgotProof struct {
	Forgotten string `json:"forgotten"`
}

// forgetProof forgets that a worker saw a named proxy's proof (proxy_proof):
// every worker takes its word without the proof again until one sees it,
// for a zone of the CDN set up anew. An admin's, and audited: it lets the
// proxy's other customers name a client again, until then.
func (a *API) forgetProof(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("proxy")
	if !proxyNameShape(name) {
		writeErr(w, http.StatusBadRequest, "proxy must be a named proxy of trusted_proxies, such as cloudflare")
		return
	}
	note(r, "proxy", name)
	ps := a.Edge.ProofsSeen()
	found, err := ps.Forget(name)
	if err != nil {
		failed(w, err)
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no worker has seen that proxy's proof, or it was forgotten already")
		return
	}
	writeJSON(w, http.StatusOK, ForgotProof{Forgotten: name})
}

// proxyNameShape is the shape of a named proxy's name: lower-case letters.
func proxyNameShape(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}
