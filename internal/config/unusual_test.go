package config

import (
	"strings"
	"testing"
	"time"
)

// login.unusual is on with login endpoints unless turned off, and its
// bounds are checked.
func TestLoginUnusual(t *testing.T) {
	ep := "login:\n  endpoints: [{path: /login, account: email}]\n"
	c, err := loadYAML(t, ep)
	if err != nil {
		t.Fatal(err)
	}
	if !c.LoginUnusual() {
		t.Error("on by default with endpoints")
	}
	c, _ = loadYAML(t, "")
	if c.LoginUnusual() {
		t.Error("on without endpoints")
	}
	c, err = loadYAML(t, ep+"  unusual: {enabled: false, learn: 5, forget: 720h}\n")
	if err != nil || c.LoginUnusual() || c.Login.Unusual.Learn != 5 || c.Login.Unusual.Forget != 720*time.Hour {
		t.Errorf("set: %v %+v", err, c.Login.Unusual)
	}
	for _, body := range []string{"  unusual: {learn: 500}\n", "  unusual: {forget: 1h}\n", "  unusual: {max_accounts: -1}\n"} {
		if _, err := loadYAML(t, ep+body); err == nil || !strings.Contains(err.Error(), "login.unusual") {
			t.Errorf("%s: %v", body, err)
		}
	}
}
