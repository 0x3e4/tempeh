package main

import (
	"cmp"
	"flag"
	"fmt"
	"net/url"
	"strings"

	"github.com/0x3e4/tempeh/internal/api"
)

const networkUsage = "usage: tempeh ctl network [set all|<host> [-grpc on|off] [-country-header <name>|off] [-true-client-ip on|off] [-pseudo-ipv4 off|add|overwrite] [-method-override drop|keep]|off <host>]"

// network shows what network says for every host and each host of its
// own, and what tempeh does without it; set changes it, off takes a
// host's own entry out (docs "Network").
func (c *ctl) network(args []string) error {
	if len(args) == 0 {
		var rep api.NetworkReport
		return c.get("/v1/network", &rep, func() { printNetwork(&rep) })
	}
	switch args[0] {
	case "off":
		if len(args) != 2 {
			return fmt.Errorf("usage: tempeh ctl network off <host>")
		}
		return c.do("DELETE", "/v1/network/hosts/"+url.PathEscape(args[1]), nil, nil)
	case "set":
	default:
		return fmt.Errorf(networkUsage)
	}
	if len(args) < 2 || strings.HasPrefix(args[1], "-") {
		return fmt.Errorf(networkUsage)
	}
	host := args[1]
	var set api.NetworkSettings
	var country string
	fs := flag.NewFlagSet("network", flag.ExitOnError)
	fs.StringVar(&set.GRPC, "grpc", "", "on: gRPC calls pass as gRPC, judged on their first messages; off: as any request (inherit, for a host: every host's)")
	fs.StringVar(&country, "country-header", "", "the header the upstream is told the client's country in, such as CF-IPCountry; off: none (inherit, for a host)")
	fs.StringVar(&set.TrueClientIP, "true-client-ip", "", "on: the upstream is told the client's address in True-Client-IP (inherit, for a host)")
	fs.StringVar(&set.PseudoIPv4, "pseudo-ipv4", "", "an IPv6 client's IPv4 from 240.0.0.0/4: off, add (X-Tempeh-Pseudo-IPv4) or overwrite (in the client's place) (inherit, for a host)")
	fs.StringVar(&set.MethodOverride, "method-override", "", "X-HTTP-Method-Override and its kin: drop (taken away) or keep (passed on, the method they name judged) (inherit, for a host)")
	fs.Parse(args[2:])
	if fs.NArg() > 0 {
		return fmt.Errorf(networkUsage)
	}
	if host != "all" && host != "*" {
		set.Host = host
	}
	switch country {
	case "":
	case "off":
		none := ""
		set.CountryHeader = &none
	default:
		set.CountryHeader = &country
	}
	if set.GRPC == "" && set.TrueClientIP == "" && set.PseudoIPv4 == "" && set.MethodOverride == "" && set.CountryHeader == nil {
		return fmt.Errorf("network set: one of -grpc, -country-header, -true-client-ip, -pseudo-ipv4, -method-override")
	}
	var rep api.NetworkReport
	if err := c.do("PUT", "/v1/network", set, &rep); err != nil {
		return err
	}
	printNetwork(&rep)
	return nil
}

func printNetwork(rep *api.NetworkReport) {
	onOff := map[bool]string{true: "on", false: "off"}
	w := table()
	fmt.Fprintln(w, "HOST\tGRPC\tCOUNTRY HEADER\tTRUE-CLIENT-IP\tPSEUDO IPV4\tMETHOD OVERRIDE")
	fmt.Fprintf(w, "all\t%s\t%s\t%s\t%s\t%s\n", onOff[rep.GRPC], cmp.Or(clean(rep.CountryHeader), "-"), onOff[rep.TrueClientIP], clean(rep.PseudoIPv4),
		clean(rep.MethodOverride))
	for _, h := range rep.Hosts {
		b := func(v *bool) string {
			if v == nil {
				return "(all)"
			}
			return onOff[*v]
		}
		s := func(v *string) string {
			if v == nil {
				return "(all)"
			}
			return cmp.Or(clean(*v), "-")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(h.Host), b(h.GRPC), s(h.CountryHeader), b(h.TrueClientIP), s(h.PseudoIPv4), s(h.MethodOverride))
	}
	w.Flush()
	listen := make([]string, len(rep.Listen))
	for i, l := range rep.Listen {
		listen[i] = clean(l)
	}
	fmt.Printf("\nlisten: %s (IPv4 and IPv6: %s, HTTP/3: %s)\n", cmp.Or(strings.Join(listen, " "), "-"), yesNo(rep.DualStack), yesNo(rep.HTTP3))
	size := "no bound"
	if rep.MaxSize > 0 {
		size = fmt.Sprintf("%d bytes", rep.MaxSize)
	}
	fmt.Printf("upload size: %s; network error logging: %s; onion service: %s\n", size, yesNo(rep.NEL), yesNo(rep.Onion))
	fmt.Printf("client country from: %s\n", cmp.Or(clean(rep.CountryFrom), "nowhere (XX to the upstream)"))
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
