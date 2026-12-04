package main

import (
	"cmp"
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/0x3e4/tempeh/internal/api"
)

const roomPathsUsage = "usage: tempeh ctl room-paths [set <name> -host <host> -paths /a/**,/b [-always] [-active 200] [-per-minute 30] [-queue fifo|random|reject] [-json-wait on|off]|off <name>|except [<path>...|-none]]"

// roomPaths lists, sets and takes out the rooms for some paths
// (waiting_room.rooms), and sets the paths that never wait
// (waiting_room.except).
func (c *ctl) roomPaths(args []string) error {
	if len(args) == 0 {
		var rep api.RoomsReport
		return c.get("/v1/rooms", &rep, func() {
			if len(rep.Paths) == 0 {
				fmt.Println("no room for some paths")
			} else {
				w := table()
				fmt.Fprintln(w, "NAME\tHOST\tPATHS\tALWAYS\tACTIVE\tPER MINUTE\tQUEUE\tJSON\tEVENTS")
				num := func(n int) string {
					switch {
					case n == 0:
						return "-"
					case n < 0:
						return "no bound"
					}
					return strconv.Itoa(n)
				}
				for _, r := range rep.Paths {
					js := "-"
					if r.JSON != nil {
						js = map[bool]string{true: "wait", false: "turned away"}[*r.JSON]
					}
					paths := make([]string, len(r.Paths))
					for i, p := range r.Paths {
						paths[i] = clean(p)
					}
					events := make([]string, len(r.Events))
					for i, e := range r.Events {
						events[i] = clean(e)
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\t%s\t%s\t%s\t%s\n", clean(r.Name), clean(r.Host), strings.Join(paths, " "), r.Always,
						num(r.Active), num(r.NewPerMinute), cmp.Or(clean(r.Queue), "-"), js, cmp.Or(strings.Join(events, " "), "-"))
				}
				w.Flush()
			}
			if len(rep.Except) > 0 {
				except := make([]string, len(rep.Except))
				for i, p := range rep.Except {
					except[i] = clean(p)
				}
				fmt.Println("never wait:", strings.Join(except, " "))
			}
		})
	}
	switch args[0] {
	case "off":
		if len(args) != 2 {
			return fmt.Errorf("usage: tempeh ctl room-paths off <name>")
		}
		return c.do("DELETE", "/v1/rooms/paths/"+url.PathEscape(args[1]), nil, nil)
	case "except":
		paths := args[1:]
		if len(paths) == 0 {
			return fmt.Errorf("usage: tempeh ctl room-paths except <path>... (or -none to empty it)")
		}
		if len(paths) == 1 && paths[0] == "-none" {
			paths = []string{}
		}
		if err := c.do("PUT", "/v1/rooms/except", api.RoomExcept{Paths: paths}, nil); err != nil {
			return err
		}
		fmt.Printf("never wait: %s\n", cmp.Or(strings.Join(paths, " "), "none"))
		return nil
	case "set":
	default:
		return fmt.Errorf(roomPathsUsage)
	}
	if len(args) < 2 {
		return fmt.Errorf(roomPathsUsage)
	}
	name := args[1]
	var r api.RoomPath
	var paths, jsonWait string
	fs := flag.NewFlagSet("room-paths", flag.ExitOnError)
	fs.StringVar(&r.Host, "host", "", "a host name, an address or *.domain")
	fs.StringVar(&paths, "paths", "", "the paths, comma-separated: /checkout/**,/cart (* one segment, ** at the end any rest)")
	fs.BoolVar(&r.Always, "always", false, "open all the time: visitors wait only once it is full (a host name, not *.domain)")
	fs.IntVar(&r.Active, "active", 0, "visitors it takes at once (0: waiting_room's)")
	fs.IntVar(&r.NewPerMinute, "per-minute", 0, "visitors let in a minute at most (0: waiting_room's, -1: no bound)")
	fs.StringVar(&r.Queue, "queue", "", "how those who wait get in: fifo, random or reject (waiting_room's when left out)")
	fs.StringVar(&jsonWait, "json-wait", "", "on: a client asking for JSON waits too; off: it is turned away (waiting_room's when left out)")
	fs.Parse(args[2:])
	if r.Host == "" || paths == "" {
		return fmt.Errorf("-host and -paths: which host, and which of its paths")
	}
	r.Paths = strings.Split(paths, ",")
	switch jsonWait {
	case "":
	case "on", "off":
		on := jsonWait == "on"
		r.JSON = &on
	default:
		return fmt.Errorf("-json-wait: on or off")
	}
	if err := c.do("PUT", "/v1/rooms/paths/"+url.PathEscape(name), r, nil); err != nil {
		return err
	}
	fmt.Printf("%s: %s %s in a room of their own\n", name, r.Host, strings.Join(r.Paths, " "))
	return nil
}
