package privacypass

import (
	"errors"
	"testing"

	"github.com/0x3e4/tempeh/internal/netguard"
)

// An issuer's directory is read from public addresses only: never tempeh's
// own host, a private network or the cloud's metadata.
func TestIssuerClientPublicOnly(t *testing.T) {
	c := issuerClient()
	for _, u := range []string{"https://127.0.0.1/", "https://10.0.0.1/", "https://169.254.169.254/", "https://[::1]/"} {
		_, err := c.Get(u)
		var refused *netguard.RefusedError
		if !errors.As(err, &refused) {
			t.Errorf("%s: %v", u, err)
		}
	}
}
