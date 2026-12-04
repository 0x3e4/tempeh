package main

import (
	"cmp"
	"flag"
	"fmt"
	"net/url"
	"strconv"

	"github.com/0x3e4/tempeh/internal/api"
)

// roomEvents lists, sets and takes out the waiting rooms set for a time
// (waiting_room.events): tempeh ctl room-events [set <name> ...|off <name>].
func (c *ctl) roomEvents(args []string) error {
	if len(args) == 0 {
		var rep api.RoomsReport
		return c.get("/v1/rooms", &rep, func() {
			if len(rep.Events) == 0 {
				fmt.Println("no waiting room is set for a time")
				return
			}
			w := table()
			fmt.Fprintln(w, "NAME\tHOST\tROOM\tOPENS\tSTART\tEND\tSHUFFLE\tACTIVE\tPER MINUTE\tQUEUE\tSTATE")
			for _, e := range rep.Events {
				num := func(n int) string {
					switch {
					case n == 0:
						return "-"
					case n < 0:
						return "no bound"
					}
					return strconv.Itoa(n)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%v\t%s\t%s\t%s\t%s\n", clean(e.Name), clean(e.Host), cmp.Or(clean(e.Room), "-"), e.Opens, e.Start, e.End, e.Shuffle,
					num(e.Active), num(e.NewPerMinute), cmp.Or(clean(e.Queue), "-"), e.State)
			}
			w.Flush()
		})
	}
	switch args[0] {
	case "off":
		if len(args) != 2 {
			return fmt.Errorf("usage: tempeh ctl room-events off <name>")
		}
		return c.do("DELETE", "/v1/rooms/events/"+url.PathEscape(args[1]), nil, nil)
	case "set":
	default:
		return fmt.Errorf("usage: tempeh ctl room-events [set <name> -host <host> -start <time> -end <time> ...|off <name>]")
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: tempeh ctl room-events set <name> -host <host> -start <time> -end <time> [-prequeue 30m] [-shuffle] [-active 500] [-per-minute 100] [-queue fifo|random|reject] [-room <name>]")
	}
	name := args[1]
	var e api.RoomEvent
	fs := flag.NewFlagSet("room-events", flag.ExitOnError)
	fs.StringVar(&e.Host, "host", "", "a host name, an address or *.domain")
	fs.StringVar(&e.Start, "start", "", "when it starts, with the offset: 2026-12-24T18:00:00+01:00")
	fs.StringVar(&e.End, "end", "", "when it ends, the same way")
	fs.StringVar(&e.Prequeue, "prequeue", "", "this long before the start the room opens and those who come wait for it, such as 30m")
	fs.BoolVar(&e.Shuffle, "shuffle", false, "draw the order of those who came before the start, at the start")
	fs.IntVar(&e.Active, "active", 0, "visitors the host takes at once during it (0: the host's)")
	fs.IntVar(&e.NewPerMinute, "per-minute", 0, "visitors let in a minute at most during it (0: the host's, -1: no bound)")
	fs.StringVar(&e.Queue, "queue", "", "how those who wait get in during it: fifo, random or reject (the host's when left out)")
	fs.StringVar(&e.Room, "room", "", "one of waiting_room.rooms, of the same host, instead of the host's room")
	fs.Parse(args[2:])
	if e.Host == "" || e.Start == "" || e.End == "" {
		return fmt.Errorf("-host, -start and -end: which host, and when")
	}
	if err := c.do("PUT", "/v1/rooms/events/"+url.PathEscape(name), e, nil); err != nil {
		return err
	}
	where := e.Host + "'s waiting room"
	if e.Room != "" {
		where = e.Host + "'s room " + e.Room
	}
	fmt.Printf("%s: %s from %s to %s\n", name, where, e.Start, e.End)
	return nil
}
