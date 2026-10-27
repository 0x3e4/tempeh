package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/0x3e4/tempeh/internal/kernel"
)

// cmdEnforce runs the kernel enforcer: a separate process with
// CAP_NET_ADMIN that applies tempeh's blocklist with nftables, so tempeh
// itself never needs privileges.
func cmdEnforce(args []string) error {
	fs := flag.NewFlagSet("enforce", flag.ExitOnError)
	base := fs.String("url", envOr("TEMPEH_ADMIN_URL", "http://127.0.0.1:9000"), "tempeh admin API URL; for several workers, their URLs separated by commas")
	token := fs.String("token", os.Getenv("TEMPEH_READ_TOKEN"), "read (or admin) token")
	tokenFile := fs.String("token-file", "/data/read.token", "file with the token")
	ports := fs.String("ports", "", `ports to protect (TCP and UDP), e.g. "80,443" (required; "all" blocks every port, including SSH)`)
	table := fs.String("table", "tempeh", "nftables table name (inet family)")
	never := fs.String("never", "", "comma-separated prefixes never to block (loopback and link-local always are)")
	maxEntries := fs.Int("max-entries", 100_000, "maximum ranges in the kernel")
	maxTTL := fs.Duration("max-ttl", 0, "longest timeout per element; permanent bans are refreshed (default 1h)")
	nftBin := fs.String("nft", "nft", "nft binary")
	dry := fs.Bool("dry-run", false, "print the nft scripts instead of applying them")
	keep := fs.Bool("keep", false, "keep the table (and its blocks, until they time out) on exit")
	fs.Parse(args)

	opt := kernel.Options{Table: *table, MaxEntries: *maxEntries, MaxTTL: *maxTTL}
	switch p := strings.TrimSpace(*ports); p {
	case "":
		return errors.New("-ports is required (the ports tempeh serves, e.g. 80,443)")
	case "all":
		opt.AllPorts = true
	default:
		for _, s := range strings.Split(p, ",") {
			n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("invalid port %q", s)
			}
			opt.Ports = append(opt.Ports, uint16(n))
		}
	}
	for _, s := range strings.Split(*never, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return fmt.Errorf("-never %q: %v", s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		opt.NeverBlock = append(opt.NeverBlock, p)
	}
	tok := *token
	if tok == "" {
		data, err := os.ReadFile(*tokenFile)
		if err != nil {
			return fmt.Errorf("no token: set -token, TEMPEH_READ_TOKEN or -token-file (%v)", err)
		}
		tok = strings.TrimSpace(string(data))
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	e := &kernel.Enforcer{Opt: opt, URL: *base, Token: tok, NFT: *nftBin, DryRun: *dry, Keep: *keep, Log: log}
	log.Info("enforcer starting", "url", *base, "table", "inet "+*table, "ports", *ports)
	return e.Run(ctx)
}
