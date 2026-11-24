package api

import (
	"net/http"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// tlsNames is GET /v1/tls/names: the names of the cipher suites,
// extensions and signature algorithms tempeh knows, by 4-digit hex code,
// and which cipher suites are weak. The dashboard shows a raw JA4 by them.
func (a *API) tlsNames(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "private, max-age=86400") // they change with a release only
	writeJSON(w, http.StatusOK, fingerprint.Names())
}
