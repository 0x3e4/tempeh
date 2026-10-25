package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config file")
	fs.Parse(args)

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	for _, p := range []string{cfg.Events.Path, cfg.State.BansFile, cfg.Admin.TokenFile} {
		if p != "" && p != "-" {
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return err
			}
		}
	}

	rs, diag := cfg.BuildRules()
	logDiagnostics(log, diag)
	eng := engine.New(rs)

	bans, err := state.NewBans(cfg.State.BansFile)
	if err != nil {
		return err
	}
	evlog, err := events.Open(cfg.Events)
	if err != nil {
		return err
	}
	defer evlog.Close()
	tracker := state.NewTracker(cfg.State.MaxClients, cfg.State.PenaltyHalfLife)

	srv, err := edge.New(cfg, eng, tracker, bans, evlog, log)
	if err != nil {
		return err
	}

	token, err := adminToken(cfg, log)
	if err != nil {
		return err
	}
	var reloadMu sync.Mutex
	admin := &api.API{
		Edge:    srv,
		Token:   token,
		Started: time.Now(),
		Reload: func() (*config.Diagnostics, error) {
			reloadMu.Lock()
			defer reloadMu.Unlock()
			// Re-read the config file for rule paths and Sigma options;
			// listeners and upstream need a restart to change.
			fresh, err := config.Load(*cfgPath)
			if err != nil {
				return nil, err
			}
			rs, diag := fresh.BuildRules()
			eng.Swap(rs)
			logDiagnostics(log, diag)
			return diag, nil
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		// SIGHUP reloads rules, like nginx -s reload.
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		for range hup {
			if _, err := admin.Reload(); err != nil {
				log.Error("reload failed", "err", err)
			}
		}
	}()

	if cfg.Admin.Listen != "" {
		ln, err := net.Listen("tcp", cfg.Admin.Listen)
		if err != nil {
			return err
		}
		log.Info("admin api listening", "addr", ln.Addr().String())
		adminSrv := &http.Server{Handler: admin.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := adminSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("admin api", "err", err)
			}
		}()
		defer adminSrv.Close()
	}
	return srv.Run(ctx)
}

func logDiagnostics(log *slog.Logger, d *config.Diagnostics) {
	for _, err := range d.PolicyErrors {
		log.Error("policy rule not loaded", "err", err)
	}
	for _, f := range d.Sigma.Failed {
		log.Warn("sigma rule not loaded", "file", f.File, "reason", f.Reason)
	}
	log.Info("rules loaded", "policies", d.Policies, "sigma", len(d.Sigma.Loaded),
		"sigma_skipped", len(d.Sigma.Skipped), "sigma_failed", len(d.Sigma.Failed))
}

// adminToken returns the configured token, or reads/creates token_file.
func adminToken(cfg *config.Config, log *slog.Logger) (string, error) {
	if cfg.Admin.Token != "" {
		return cfg.Admin.Token, nil
	}
	if cfg.Admin.TokenFile == "" {
		return "", errors.New("admin API needs a token: set TEMPEH_ADMIN_TOKEN or admin.token_file")
	}
	if data, err := os.ReadFile(cfg.Admin.TokenFile); err == nil {
		if t := strings.TrimSpace(string(data)); t != "" {
			return t, nil
		}
	}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	if err := os.WriteFile(cfg.Admin.TokenFile, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	log.Info("generated admin token", "file", cfg.Admin.TokenFile)
	return token, nil
}
