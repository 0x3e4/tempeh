package edge

import "testing"

// What names the software behind tempeh does not reach the client, unless
// hide_response_headers says to keep it.
func TestHideResponseHeaders(t *testing.T) {
	resp, _ := newHarness(t, "").get("/powered", browserHeaders)
	if resp.Header.Get("Server") != "" || resp.Header.Get("X-Powered-By") != "" || resp.Header.Get("X-Custom") != "kept" {
		t.Errorf("default: %v", resp.Header)
	}
	resp, _ = newHarness(t, "hide_response_headers: []\n").get("/powered", browserHeaders)
	if resp.Header.Get("Server") != "nginx/1.29.8" || resp.Header.Get("X-Powered-By") != "PHP/8.4.1" {
		t.Errorf("kept: %v", resp.Header)
	}
}
