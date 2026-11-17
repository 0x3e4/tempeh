package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/greynoise"
	"github.com/0x3e4/tempeh/internal/state"
)

// GreyNoise on the dashboard: whether it looks addresses up, how many
// today, its key (a secret, as the Apprise settings), and the rest of
// greynoise in tempeh.yaml.

// offForPrivacy is why GreyNoise stays off with pseudonyms.
const offForPrivacy = "privacy.addresses is pseudonymize: tempeh sends no address to GreyNoise"

// GreyNoiseOptions are the GreyNoise options in effect: tempeh.yaml's, with
// the key from TEMPEH_GREYNOISE_KEY or else the one the dashboard kept, and
// off with privacy.addresses: pseudonymize, whatever enabled says: the
// lookups would send clients' addresses to a third party.
func GreyNoiseOptions(cfg *config.Config, secrets map[string]string) greynoise.Options {
	o := cfg.GreyNoise
	if o.Key == "" {
		o.Key = secrets[state.SecretGreyNoise]
	}
	if cfg.Privacy.Addresses == "pseudonymize" {
		o.Enabled = false
	}
	return o
}

// GreyNoiseReport is how GreyNoise stands, for admins: the key only as set
// or not, and where from.
type GreyNoiseReport struct {
	Enabled    bool   `json:"enabled"`           // as tempeh.yaml says
	On         bool   `json:"on"`                // and looking up
	OffWhy     string `json:"off_why,omitempty"` // why not, when enabled
	KeySet     bool   `json:"key_set"`
	KeyFrom    string `json:"key_from,omitempty"` // env, dashboard
	DailyLimit int    `json:"daily_limit"`
	Cache      string `json:"cache"`
	MinScore   int    `json:"min_score"`
	Writes     bool   `json:"writes"`
	Why        string `json:"why,omitempty"`
	greynoise.Status
}

func (a *API) greyNoiseReport() GreyNoiseReport {
	cfg, sec := a.Config(), a.Secrets.Values()
	o := GreyNoiseOptions(cfg, sec)
	rep := GreyNoiseReport{Enabled: cfg.GreyNoise.Enabled, On: o.Enabled && a.Edge.GreyNoise != nil, KeySet: o.Key != "",
		DailyLimit: o.DailyLimit, Cache: o.Cache.String(), MinScore: o.MinScore, Status: a.Edge.GreyNoise.Status()}
	switch {
	case os.Getenv("TEMPEH_GREYNOISE_KEY") != "":
		rep.KeyFrom = fromEnv
	case sec[state.SecretGreyNoise] != "":
		rep.KeyFrom = fromDashboard
	}
	if cfg.GreyNoise.Enabled && cfg.Privacy.Addresses == "pseudonymize" {
		rep.OffWhy = offForPrivacy
	}
	fs := a.configFileState()
	rep.Writes, rep.Why = fs.Writes, fs.Why
	return rep
}

func (a *API) getGreyNoise(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.greyNoiseReport())
}

// GreyNoiseRequest changes GreyNoise; a field left out stays. An empty key
// takes out the one the dashboard kept.
type GreyNoiseRequest struct {
	Enabled    *bool   `json:"enabled"`
	Key        *string `json:"key"`
	DailyLimit *int    `json:"daily_limit"`
	Cache      *string `json:"cache"`
	MinScore   *int    `json:"min_score"`
}

func (a *API) setGreyNoise(w http.ResponseWriter, r *http.Request) {
	var req GreyNoiseRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	cur := a.Config().GreyNoise
	var ops []ConfigOp
	var changed []string
	if req.Key != nil {
		if a.Secrets == nil {
			writeErr(w, http.StatusConflict, "this tempeh keeps no secrets: set TEMPEH_GREYNOISE_KEY")
			return
		}
		if os.Getenv("TEMPEH_GREYNOISE_KEY") != "" {
			writeErr(w, http.StatusConflict, "the key is set by TEMPEH_GREYNOISE_KEY: change it there")
			return
		}
		if k := strings.TrimSpace(*req.Key); len(k) > 256 || strings.ContainsAny(k, " \t\r\n") {
			writeErr(w, http.StatusBadRequest, "key: GreyNoise's API key, one word")
			return
		}
		changed = append(changed, "key")
	}
	if req.Enabled != nil && *req.Enabled != cur.Enabled {
		ops = append(ops, ConfigOp{Set: []string{"greynoise", "enabled"}, Value: *req.Enabled})
		changed = append(changed, "enabled")
	}
	if req.DailyLimit != nil {
		if *req.DailyLimit < 0 || *req.DailyLimit > 1_000_000 {
			writeErr(w, http.StatusBadRequest, "daily_limit: from 0 to 1000000")
			return
		}
		if *req.DailyLimit != cur.DailyLimit {
			ops = append(ops, ConfigOp{Set: []string{"greynoise", "daily_limit"}, Value: *req.DailyLimit})
			changed = append(changed, "daily_limit")
		}
	}
	if req.Cache != nil {
		d, err := time.ParseDuration(*req.Cache)
		if err != nil || d < time.Minute || d > 30*24*time.Hour {
			writeErr(w, http.StatusBadRequest, "cache: from 1m to 720h, such as 24h")
			return
		}
		if d != cur.Cache {
			ops = append(ops, ConfigOp{Set: []string{"greynoise", "cache"}, Value: d.String()})
			changed = append(changed, "cache")
		}
	}
	if req.MinScore != nil {
		if *req.MinScore < 0 || *req.MinScore > 1000 {
			writeErr(w, http.StatusBadRequest, "min_score: from 0 (only what tempeh acted on) to 1000")
			return
		}
		if *req.MinScore != cur.MinScore {
			ops = append(ops, ConfigOp{Set: []string{"greynoise", "min_score"}, Value: *req.MinScore})
			changed = append(changed, "min_score")
		}
	}
	note(r, "changed", strings.Join(changed, ","))
	if len(ops) > 0 {
		yes, handled := a.toFile(w)
		switch {
		case handled:
			return
		case !yes:
			writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change greynoise there")
			return
		}
		if !a.inFile(w, r, ops...) {
			return
		}
	}
	if req.Key != nil {
		k := strings.TrimSpace(*req.Key)
		note(r, "key", map[bool]string{true: "set", false: "taken out"}[k != ""])
		if err := a.Secrets.Set(state.SecretGreyNoise, k, a.actor(r)); err != nil {
			failed(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, a.greyNoiseReport())
}

// GreyNoiseCheck is what GreyNoise says of one address, asked now.
type GreyNoiseCheck struct {
	IP string `json:"ip"`
	engine.GreyNoise
}

// checkGreyNoise looks one address up now, for an admin trying the key: it
// counts against the daily limit.
func (a *API) checkGreyNoise(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ip: an address, such as 203.0.113.7")
		return
	}
	note(r, "ip", a.shown(ip.String()))
	if !greynoise.Lookable(ip) {
		writeErr(w, http.StatusBadRequest, "ip: "+ip.String()+" is not a public address; GreyNoise is not asked about it")
		return
	}
	if a.Config().Privacy.Addresses == "pseudonymize" {
		writeErr(w, http.StatusConflict, offForPrivacy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res, err := a.Edge.GreyNoise.Lookup(ctx, ip)
	if err != nil {
		note(r, "outcome", "failure", "err", err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, GreyNoiseCheck{IP: ip.Unmap().String(), GreyNoise: *res})
}
