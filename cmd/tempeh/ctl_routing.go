package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/api"
)

// The route editor over the admin API: what the dashboard's editor does,
// for scripts and as the way back in when a change locked the dashboard
// out. tempeh ctl routes show|versions|plan|set|restore and tempeh ctl
// backends show|versions|plan|set|restore|rm.
//
// show writes what set reads back: the host's routes (or the backend) as
// they are under routes.<host>, each URL with a password or query as its
// token (secret:), which brings back that URL; and a first line with the
// version it was read at, so a set made on it is refused when someone
// changed the routes since.

const routingUsage = "usage: tempeh ctl routes show|versions <host> | plan|set <host> <file> [-version V] | restore <host> <version>\n" +
	"       tempeh ctl backends show|versions <name> | plan|set <name> <file> [-version V] | restore <name> <version> | rm <name>"

// quiet makes a call whose answer ctl reads itself, whatever -json says.
func (c *ctl) quiet(method, path string, body, out any) error {
	j := c.json
	c.json = false
	defer func() { c.json = j }()
	return c.do(method, path, body, out)
}

// result prints out as JSON with -json; else says it in words.
func (c *ctl) result(out any, words func()) {
	if c.json {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return
	}
	words()
}

// routesEditor handles tempeh ctl routes show|versions|plan|set|restore;
// handled is false for the other routes commands.
func (c *ctl) routesEditor(args []string) (handled bool, err error) {
	if len(args) < 2 {
		return false, nil
	}
	host := args[1]
	base := "/v1/routes/" + url.PathEscape(host)
	switch {
	case args[0] == "show" && len(args) == 2:
		var src api.RoutesSource
		if err := c.quiet("GET", base+"/source", nil, &src); err != nil {
			return true, err
		}
		c.result(src, func() {
			if !src.Exists {
				fmt.Printf("# %s has no routes in tempeh.yaml\n", clean(host))
				return
			}
			printEntry(os.Stdout, src.Version, src.Routes)
		})
		return true, nil
	case args[0] == "versions" && len(args) == 2:
		var vs []api.RoutesVersion
		if err := c.quiet("GET", base+"/versions", nil, &vs); err != nil {
			return true, err
		}
		c.result(vs, func() {
			if len(vs) == 0 {
				fmt.Println("no earlier version kept")
			}
			for _, v := range vs {
				fmt.Printf("%s  before %s  %s\n", v.Name, v.At.Local().Format("2006-01-02 15:04:05"), routesSummary(v.Exists, v.Routes))
			}
		})
		return true, nil
	case (args[0] == "plan" || args[0] == "set") && len(args) >= 3:
		fs := flag.NewFlagSet("routes "+args[0], flag.ExitOnError)
		version := fs.String("version", "", "the version the file was made on (show writes it in its first line)")
		fs.Parse(args[3:])
		var l api.RouteListDoc
		read, err := readEntry(args[2], &l)
		if err != nil {
			return true, err
		}
		return true, c.changeRoutes(host, args[0] == "set", api.RoutesChange{Routes: l, Version: cmpOr(*version, read)})
	case args[0] == "restore" && len(args) == 3:
		var vs []api.RoutesVersion
		if err := c.quiet("GET", base+"/versions", nil, &vs); err != nil {
			return true, err
		}
		for _, v := range vs {
			if v.Name == args[2] {
				if !v.Exists {
					return true, fmt.Errorf("%s had no routes then: tempeh ctl routes rm %s takes them out", host, host)
				}
				return true, c.changeRoutes(host, true, api.RoutesChange{Routes: v.Routes, From: v.Name})
			}
		}
		return true, fmt.Errorf("no version %s of %s: tempeh ctl routes versions %s lists them", args[2], host, host)
	}
	return false, nil
}

// changeRoutes plans, or saves, a host's routes on ch.Version, or on the
// version in effect when the file named none. A save to the host the
// dashboard is opened under is confirmed here at once: whoever runs ctl
// decides.
func (c *ctl) changeRoutes(host string, save bool, ch api.RoutesChange) error {
	base := "/v1/routes/" + url.PathEscape(host)
	if ch.Version == "" {
		var src api.RoutesSource
		if err := c.quiet("GET", base+"/source", nil, &src); err != nil {
			return err
		}
		ch.Version = src.Version
		if save && !c.json {
			fmt.Fprintln(os.Stderr, "no version in the file: saved on the routes in effect now")
		}
	}
	ch.Confirm = host
	if !save {
		var p api.RoutingPlan
		if err := c.quiet("POST", base+"/plan", ch, &p); err != nil {
			return err
		}
		c.result(p, func() { printPlan(os.Stdout, &p) })
		return nil
	}
	var saved api.RoutesSaved
	if err := c.quiet("PUT", base, ch, &saved); err != nil {
		return err
	}
	if saved.Revert != "" {
		if err := c.quiet("POST", "/v1/routing/confirm/"+url.PathEscape(saved.Revert), nil, nil); err != nil {
			return fmt.Errorf("saved, but not confirmed (it is undone within a minute): %w", err)
		}
	}
	c.result(saved, func() { fmt.Printf("saved %s, version %s\n", clean(host), saved.Version) })
	return nil
}

func (c *ctl) backends(args []string) error {
	if len(args) < 2 {
		return errors.New(routingUsage)
	}
	name := args[1]
	base := "/v1/backends/" + url.PathEscape(name)
	switch {
	case args[0] == "show" && len(args) == 2:
		var src api.BackendSource
		if err := c.quiet("GET", base+"/source", nil, &src); err != nil {
			return err
		}
		c.result(src, func() {
			if !src.Exists {
				fmt.Printf("# no backend %s in tempeh.yaml\n", clean(name))
				return
			}
			fmt.Printf("# named by %s\n", orNone(src.UsedBy))
			printEntry(os.Stdout, src.Version, src.Backend)
		})
		return nil
	case args[0] == "versions" && len(args) == 2:
		var vs []api.BackendVersion
		if err := c.quiet("GET", base+"/versions", nil, &vs); err != nil {
			return err
		}
		c.result(vs, func() {
			if len(vs) == 0 {
				fmt.Println("no earlier version kept")
			}
			for _, v := range vs {
				fmt.Printf("%s  before %s  %s\n", v.Name, v.At.Local().Format("2006-01-02 15:04:05"), upstreamSummary(v.Exists, v.Backend.Upstream))
			}
		})
		return nil
	case (args[0] == "plan" || args[0] == "set") && len(args) >= 3:
		fs := flag.NewFlagSet("backends "+args[0], flag.ExitOnError)
		version := fs.String("version", "", "the version the file was made on (show writes it in its first line)")
		fs.Parse(args[3:])
		var b api.BackendDoc
		read, err := readEntry(args[2], &b)
		if err != nil {
			return err
		}
		return c.changeBackend(name, args[0] == "set", api.BackendChange{Backend: b, Version: cmpOr(*version, read)})
	case args[0] == "restore" && len(args) == 3:
		var vs []api.BackendVersion
		if err := c.quiet("GET", base+"/versions", nil, &vs); err != nil {
			return err
		}
		for _, v := range vs {
			if v.Name == args[2] && v.Exists {
				return c.changeBackend(name, true, api.BackendChange{Backend: v.Backend, From: v.Name})
			}
		}
		return fmt.Errorf("no version %s of backend %s: tempeh ctl backends versions %s lists them", args[2], name, name)
	case args[0] == "rm" && len(args) == 2:
		var src api.BackendSource
		if err := c.quiet("GET", base+"/source", nil, &src); err != nil {
			return err
		}
		if !src.Exists {
			return fmt.Errorf("no backend %s in tempeh.yaml", name)
		}
		return c.quiet("DELETE", base+"?version="+url.QueryEscape(src.Version), nil, nil)
	}
	return errors.New(routingUsage)
}

func (c *ctl) changeBackend(name string, save bool, ch api.BackendChange) error {
	base := "/v1/backends/" + url.PathEscape(name)
	if ch.Version == "" {
		var src api.BackendSource
		if err := c.quiet("GET", base+"/source", nil, &src); err != nil {
			return err
		}
		ch.Version = src.Version
		if save && !c.json {
			fmt.Fprintln(os.Stderr, "no version in the file: saved on the backend in effect now")
		}
	}
	ch.Confirm = name
	if !save {
		var p api.RoutingPlan
		if err := c.quiet("POST", base+"/plan", ch, &p); err != nil {
			return err
		}
		c.result(p, func() { printPlan(os.Stdout, &p) })
		return nil
	}
	var saved api.RoutesSaved
	if err := c.quiet("PUT", base, ch, &saved); err != nil {
		return err
	}
	if saved.Revert != "" {
		if err := c.quiet("POST", "/v1/routing/confirm/"+url.PathEscape(saved.Revert), nil, nil); err != nil {
			return fmt.Errorf("saved, but not confirmed (it is undone within a minute): %w", err)
		}
	}
	c.result(saved, func() { fmt.Printf("saved backend %s, version %s\n", clean(name), saved.Version) })
	return nil
}

const versionLine = "# version "

// printEntry writes an entry as set reads it back: the version line, then
// the YAML, a URL with what it carries as its token (secret:).
func printEntry(w io.Writer, version string, v any) {
	fmt.Fprintf(w, "%s%s  (tempeh ctl … set reads it: a change made since is refused)\n", versionLine, version)
	var generic any
	b, _ := json.Marshal(v) // through JSON, so the tokens come along
	_ = json.Unmarshal(b, &generic)
	printYAML(w, generic)
}

// readEntry reads an entry show wrote, or one written by hand ("-":
// standard input), into v, refusing keys it does not have; version is
// the one its first line names, "" for none.
func readEntry(path string, v any) (version string, err error) {
	var data []byte
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, versionLine); ok {
			version, _, _ = strings.Cut(rest, " ")
			break
		}
		if line != "" && !strings.HasPrefix(line, "#") {
			break
		}
	}
	var generic any
	if err := yaml.Unmarshal(data, &generic); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	b, err := json.Marshal(generic)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a key mistyped is no condition left out
	if err := dec.Decode(v); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return version, nil
}

func printYAML(w io.Writer, v any) {
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	_ = enc.Encode(v)
	_ = enc.Close()
}

func printPlan(w io.Writer, p *api.RoutingPlan) {
	if p.Error != "" {
		fmt.Fprintf(w, "refused: %s\n", clean(p.Error))
	}
	for _, s := range p.Warnings {
		fmt.Fprintf(w, "warning: %s\n", clean(s))
	}
	if m := p.Moves; m != nil && m.Seen > 0 {
		fmt.Fprintf(w, "of the last %d requests for the host, %d would go elsewhere (%d to no route, %d refused)\n", m.Seen, m.Moved, m.ToNone, m.Ambiguous)
		for _, s := range m.Samples {
			fmt.Fprintf(w, "  %s %s: %s -> %s\n", clean(s.Method), short(s.Path, 80), clean(s.From), clean(s.To))
		}
	}
	switch {
	case p.Diff != "":
		fmt.Fprintln(w, p.Diff)
	case p.Error == "" && !p.Changed:
		fmt.Fprintln(w, "nothing changes")
	}
}

func routesSummary(exists bool, l api.RouteListDoc) string {
	if !exists {
		return "no routes"
	}
	parts := make([]string, len(l))
	for i, r := range l {
		to := r.Backend
		if to == "" {
			to = upstreamSummary(true, r.Upstream)
		}
		parts[i] = cmpOr(r.Path, "/") + " -> " + to
	}
	return short(strings.Join(parts, "; "), 160)
}

func upstreamSummary(exists bool, u api.UpstreamDoc) string {
	if !exists {
		return "not there"
	}
	urls := make([]string, len(u))
	for i, a := range u {
		urls[i] = a.URL
	}
	return clean(strings.Join(urls, ", "))
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "no route"
	}
	return clean(strings.Join(l, ", "))
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
