// Command tempeh is a security gateway that sits in front of a reverse proxy
// such as nginx. It identifies clients by their TLS fingerprint, behaviour
// and reputation, and scores every request with CEL policies and Sigma rules.
//
//	tempeh run       start the edge proxy and the admin API
//	tempeh ctl       talk to a running instance (bans, events, rules, ...)
//	tempeh check     validate configuration, policies and Sigma rules
//	tempeh simulate  replay recorded traffic against (new) rules
//	tempeh sigma     sync and lint Sigma rules
//	tempeh rules     publish policy rules for others to subscribe to
//	tempeh enforce   apply the kernel blocklist with nftables
package main

import (
	"fmt"
	"os"
)

// version is this release; see CHANGELOG.md. A build from a checkout can say
// more with -ldflags "-X main.version=...".
var version = "0.54.0"

const usage = `tempeh - identity-aware security gateway for self-hosted services

Usage:
  tempeh run      [-config file]                 start the proxy and admin API
  tempeh ctl      <command> [args]               control a running instance
  tempeh check    [-config file]                 validate config and rules
  tempeh simulate -events file [-config file] [-policies path] [-sigma path]
  tempeh sigma    sync [-dest dir] | lint <paths...>
  tempeh rules    keygen | sign | verify         publish policy rules others can subscribe to
  tempeh geoip    sync [-dest file] [-url URL]   download a country database (DB-IP Lite by default)
  tempeh enforce  -ports 80,443 [-url URL] [-token-file F]   apply the kernel blocklist (needs CAP_NET_ADMIN)
  tempeh health                                  exit 0 if the admin API answers (for HEALTHCHECK)
  tempeh version

Run "tempeh ctl help" for the control commands.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(args)
	case "ctl":
		err = cmdCtl(args)
	case "check":
		err = cmdCheck(args)
	case "simulate":
		err = cmdSimulate(args)
	case "sigma":
		err = cmdSigma(args)
	case "rules":
		err = cmdRules(args)
	case "geoip":
		err = cmdGeoIP(args)
	case "enforce":
		err = cmdEnforce(args)
	case "health":
		err = cmdHealth()
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// defaultConfigPath returns $TEMPEH_CONFIG, the default for -config.
func defaultConfigPath() string { return os.Getenv("TEMPEH_CONFIG") }
