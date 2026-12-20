# Waiting room

A launch, a ticket sale, a link that goes round, or an attack that gets
past the rules: more visitors than the site can serve at once. Without a
waiting room, everyone gets slow pages and errors. With it, the host takes
as many visitors as it can serve, and the others wait their turn on a page
of tempeh's, in the order they came.

```sh
tempeh ctl wait shop.example.com -for 2h -reason "launch"
tempeh ctl wait off shop.example.com
```

Or *Open the waiting room* in the protection menu at the top of the
dashboard. Like a bypass, it ends by itself, after at most 24 hours, and
`notify` tells people when it opens and closes (`bypass` in
`notify.events`). How many visitors a host takes:

```yaml
waiting_room:
  active: 1000         # visitors inside at once, per host
  idle: 5m             # a visitor without a request this long has left
  new_per_minute: 0    # visitors let in over a minute at most; 0: no bound
  queue: fifo          # those who wait get in: fifo, random or reject
  json: false          # a client asking for JSON (an app) waits too, told where it stands
  cookie: tempeh_room
  hosts:
    shop.example.com: { active: 300, new_per_minute: 60, queue: random }
    "*.example.net": { active: 50 }
```

Applied on reload. While the room is open and the host is not full,
nobody waits: a visitor comes straight in. A host's own entry sets
`active`, `new_per_minute`, `queue`, `json` or more of them; what it
leaves out is every host's.

## A pace, not only a number

`active` says how many a host serves at once. A room that opens on a
launch, or an upstream that just came back, would still fill all of them
at once, and every one starts by loading the whole site.
`new_per_minute` lets them in at a pace: no more than that many over any
minute, those who come straight in and those let in from the queue
together. Past it, a visitor gets a ticket though places are free.

The queue moves evenly: each second a sixtieth of the pace at most, so
`new_per_minute: 60` lets one in a second. Those who come straight in, the
queue empty, may come at once up to the minute's number. The minute
slides: the one before counts for as much of it as still lies within the
last sixty seconds, so the turn of a minute lets in no second batch. With
Redis, the workers count together, and one let in past the number by
another worker meanwhile takes a ticket; without Redis, each counts its
own. A script that holds no place is not counted, and comes through while
places are free and nobody waits.

A host's own `new_per_minute` goes over every host's; `-1` gives it none,
under a pace for every host. A ticket let in whose visitor never comes
back counts as one let in.

## In turn, by lot, or not at all

How those who wait get in, `queue`:

| | |
|---|---|
| `fifo` | in the order they came, the default: the waiting page says how many are ahead |
| `random` | by lot: each second, the places that came free are drawn among those waiting, each with the same chance whenever it came. Coming first is no head start, so a bot that is there at the second the room opens gains nothing. The page says how many wait with the visitor, not how many are ahead |
| `reject` | no queue: one who comes while the host is full gets a page that says to come back in a few minutes (`503`, `Retry-After`), and no ticket. Those inside keep their places |

By lot, the visitors do not draw themselves: each second, one worker
draws as many as places came free, within `active` and the pace, among
those whose page asked in the last half minute, and holds each one's
place for it as the queue does (45 seconds). Its page finds it drawn the
next time it asks. Asking more often than the page does wins nothing; a
ticket whose page stopped asking leaves the draw.

When no page of a ticket asked for `idle`, those who had tickets have
left: the queue counts as empty, and the next visitor comes straight in,
whichever way the room is set. A switch from one way to another takes
the tickets as they are: drawn by lot, or let in by number.

A host's own `queue` goes over every host's; `inherit` in the API, *as
every host* on the dashboard, takes it out again.

## Apps that ask for JSON

A page is for a browser. An app, or a site whose pages fetch their data
with their own scripts, asks for JSON and shows the answer itself: with
`json: true`, such a request (`Accept: application/json`, or a `+json`
type) that would be turned away waits as a browser does. While there is
room, it comes through as any client that shows no page, holding no
place. When it has to wait, it keeps its ticket in the room's cookie,
which it sends back, and is told where it stands, with `503` and
`Retry-After`, so nothing takes the answer for the site's data:

```json
{"waiting_room": {"state": "waiting", "ticket": 12, "ahead": 4,
  "wait_seconds": 90, "retry_seconds": 15, "reference": "4b27a0b5a3868a78"}}
```

| `state` | |
|---|---|
| `waiting` | in turn: `ahead` before it, `wait_seconds` about how long yet (0 when not known) |
| `drawing` | by lot: `waiting` others draw with it |
| `prequeue` | waiting for an event to start at `starts_at`: `ahead` before it, or with `shuffle` the order not drawn yet and `waiting` others with it |
| `rejected` | no queue (`queue: reject`): come back after `retry_seconds` |
| `full` | no ticket to wait with: come back later (not expected with `json` on) |

A ticket keeps its turn only by asking again every `retry_seconds` (15),
as the waiting page does: one that comes back later, as a webhook's
retries do, finds its turn gone, and starts at the back. Once its turn
comes, the next request gets the site's answer, and the cookie its place
inside, which counts towards `active` and `new_per_minute` as a
visitor's. Off, the default, such a client is turned away with `503`
while others wait, as before.

Turn it on for the hosts of an app, not for an API that integrations
call. The answer carries no CORS headers: a page's script on the same
site reads it, one on another origin does not.

## Changed on the dashboard

An admin changes the numbers without the file at hand: in the protection
menu, *Open the waiting room* shows how many the host picked takes, and
lets in a minute, and how those who wait get in; what is changed there
is written into tempeh.yaml before the room opens (for *every host*, the
numbers they share). *Protect* → *waiting rooms* lists them, each host's own with × to take
it out, and saves `active`, `new_per_minute`, `queue`, `json` and
`idle` for every host, or all but `idle` for a host's own; a field left
empty stays as it is.
Or:

```sh
tempeh ctl wait shop.example.com -for 2h -active 300 -per-minute 60 -queue random -json-wait on
```

Like every change from the dashboard, it needs `dashboard.actions` and
tempeh.yaml written ([Written into tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml)),
reaches every worker, and a room open now takes the new number at once.

## How it works

| | |
|---|---|
| Inside | a visitor who came in keeps its place while it is active: a request within `idle`. Its place is a cookie, bound to its network (/24, /64) and the host. |
| Full | a browser that comes then gets a ticket, the next number in the host's queue, and the waiting page: how many are ahead and about how long it takes, measured on how fast the queue moved lately. |
| The page | refreshes itself every 15 seconds, without JavaScript, on the same address: when it is the visitor's turn, that address loads. |
| Letting in | every second, one worker lets in as many tickets as places came free. A place let in is held for its visitor for 45 seconds; one who left does not come, and the place is free again. One who comes back after its place went has missed its turn: its ticket is void, and it takes a new one. |
| One ticket an address | an address (IPv6: its /64) that comes again without its cookie gets the ticket it holds, so a client cannot push the others back with many. |
| One place an address | the same for a place inside: while the place its address holds is in use, a browser coming without its cookie gets that one, not another, so a client cannot take every place. People behind one address share it. |
| Not a browser | an API client, a script or a crawler, verified bots too, comes through while there is room and holds no place; while visitors wait, it gets `503` with `Retry-After`. A request that carries a place, such as a page's own XHR, comes through. With `json`, one that asks for JSON waits too (see below). |

The waiting room comes after the rules. What a rule blocks, challenges or
tarpits is answered so; only what they let through waits. A request that
waits is a decision like any other: *challenge*, by the rule
`waiting-room`, with the ticket and how many are ahead in its reason and in
`room` (`state`: `inside`, `let_in`, `waiting`, `drawing` (by lot), `prequeue` (before an event), `full`, `rejected` (no queue) or `passed`).

With [Redis](several-hosts-redis.md#several-hosts-redis), all workers keep
one queue per host: the places, the tickets and the address that holds
each. Without it, each worker keeps its own, and `active` is each
worker's. If Redis does not answer, the request goes through rather than
keep everyone out, counted in `tempeh_room_store_failed_total`.

A queue goes 24 hours after its last use, in Redis and in memory alike;
one a worker moves is used every second, so it never goes so. In memory
a worker keeps at most 10,000. Past that, a tenth goes: those not used in
the last seconds first, then those with the fewest waiting, the fewest
inside, used longest ago, so names made up to fill memory go before a
room people wait in. A queue that
goes forgets who is inside too, and counts as empty when made again. It
counts on from past every ticket it gave, so an old ticket is void: its
holder comes in again as anyone, and waits behind no place nobody holds.

Each worker moves at most 1,000 queues a second. Past that, one goes from
its list the same way and is not moved, so nobody is let in from it,
until its next visitor comes and it is read again from the store.

> [!NOTE]
> A waiting room for `all` hosts with `hosts` empty keeps a queue for
> every name it is asked for, within those bounds. List the names in
> `hosts`, or open it for the hosts that need it.

## Opening by itself

tempeh can open a host's waiting room when its upstream is not coping,
before every visitor gets errors:

```yaml
waiting_room:
  active: 300
  auto:
    in_flight: 200     # requests at the host's upstream at once, on a worker
    latency: 3s        # the median time to the first byte over the last 30s
    errors: 30         # percent of answers the upstream failed over the last 30s
    for: 10m           # open this long after the last overload
    hosts: []          # as hosts takes them; empty: every host
```

Any threshold that is set and crossed opens the room: `in_flight` at
once, `latency` once the last 30 seconds held 20 answers with a time,
`errors` once they held 20 answers, so a few slow answers of a quiet
host are no load. A failed answer is none at all, or 502, 503 or 504
from the upstream; a client that went away, or whose upload broke off
or came too slowly, is not the upstream's failure, nor is an answer
that came while its body was still awaited. Each worker measures what
it sends, so `in_flight` is per worker. It measures up to 1,000 hosts.
Past that, a host unseen for a minute makes room, else the one with the
fewest answers in the last 30 seconds: names sent once or twice to fill
it go before a host its visitors come to. A host with a request open is
never dropped, and only when every host has one is a new host not
measured.

What the measure takes is the upstream's time, never the visitor's. A
request is at the upstream from when tempeh sends it until the answer
begins (a WebSocket's 101, a gRPC stream's headers), or tempeh's own
error page in its place, but not while tempeh waits for the visitor to
send more of its body: a slow or paused upload is not at it. The copy
of the answer to the visitor is not counted either, so one that stops
reading (an HTTP/2 client that opens no window, say) holds nothing.

A request the visitor paced gives no time to the first byte: its answer
began before all of the body came, or tempeh waited more than 50 ms for
the body. Then how long the upstream took is the visitor's pace as much
as the upstream's, and taking the wait out would let a body held back
while the upstream works make it look fast. One paced by the wait still
counts as an answer, and as a failure if it failed. One whose answer
began while its body was still awaited counts not at all (an upstream
that sheds load answers 503 without reading, and a client holding its
body open would thin the share of failures; a gRPC stream that answers
while the call still sends is such a one), nor does one the client
ended: it went, or its body broke off or was refused. So no visitor's
pace can open the room for everyone, nor keep it shut. An upstream
that works on a request while its body is still coming is not in
`in_flight` meanwhile.

It opens as *waiting room open*, by `tempeh`, with the reason, and
`notify` says so once (`bypass`). It stays open while the upstream is
overloaded and for `for` after, so that the queue, which eases the load,
does not close the room and open it again with every breath. It never
touches what a person set for the host or for all hosts: a bypass,
challenging everyone or a waiting room of theirs. Closing it by hand
while the upstream is still overloaded opens it again; raise the
thresholds instead, or narrow `hosts`.

Pick `active` with it: what the host serves well at once. The thresholds
are easiest to pick from what the host does on a normal day:
`tempeh_host_upstream_in_flight`, `tempeh_host_upstream_median_seconds`
and `tempeh_host_upstream_failed_ratio` per host are what `auto` judges
by.

## Set for a time

A launch, a ticket sale or a drop has a time everyone knows, and the
crowd comes at that second. An event opens the host's room by itself for
it, with numbers of its own:

```yaml
waiting_room:
  events:
    - name: launch
      host: shop.example.com
      start: 2026-12-24T18:00:00+01:00
      end: 2026-12-24T22:00:00+01:00
      prequeue: 30m        # the room opens this long before start
      shuffle: true        # the order of those who came before start is drawn at start
      active: 500          # 0: the host's
      new_per_minute: 100  # 0: the host's; -1: no bound
      queue: fifo          # "": the host's
```

From `start` less `prequeue` to `end` the room is open, whatever else is
set; a bypass a person set for the host goes over it. Before `start`
nobody new comes in, though places are free: those who come take a
ticket and wait on a page that says when the site opens. Those inside
from before keep their places. A script gets `503` until then.

Without `shuffle`, the pre-queue goes in in the order it came. With it,
the order of every ticket taken before `start` is drawn at `start`, so
coming first, or a bot there the second the room opened, is no head
start; those who come after `start` come after them, in turn. The
first worker to read the queue after `start` draws the order, with a
secret seed it keeps in Redis, and every worker takes that one. Without
Redis each worker draws its own, as each keeps its own queue. With
`queue: random` there is no order to draw: from `start`, places are
drawn by lot among all who wait.

An order drawn holds until all its tickets are in, whatever happens to
the event meanwhile: taken out, its `shuffle` turned off or its `start`
moved, nobody waiting loses the place it was given. A later event's draw
starts after it. Should Redis not keep the order (it needs Redis or
Valkey 7), the pre-queue goes in in turn rather than not at all.

`start` and `end` are times with their offset. An event lasts up to
7 days, `prequeue` up to 12 hours (`shuffle` needs one), and two events
of the same host, or of the same `*.domain`, may not hold its room at the
same time. One of a host may fall in the time of one of a `*.domain` over
it: while it runs, it holds the host's room in that one's place, with its
own numbers. One that is over stays listed until it
is taken out. Run the same tempeh on every worker before setting one: an
older worker refuses a file with `events`, keeps the config it had and
lets everyone through.

On the dashboard, *Protect* → *waiting rooms* lists the events, with when each
opens, and sets, changes or takes one out (an admin, with tempeh.yaml
written). The banner at the top says while one holds a room open. Or:

```sh
tempeh ctl room-events set launch -host shop.example.com \
  -start 2026-12-24T18:00:00+01:00 -end 2026-12-24T22:00:00+01:00 -prequeue 30m -shuffle
tempeh ctl room-events
tempeh ctl room-events off launch
```

A decision of a room an event holds says so in `room.event`; one that
waits for the start has `room.state` `prequeue`.

## Rooms for some paths

Often only part of a site can't take the crowd: the checkout, a search,
the login. A room of its own for those paths has its own queue and its
own numbers, and the rest of the host doesn't wait for it:

```yaml
waiting_room:
  rooms:
    - name: checkout
      host: shop.example.com     # a host name, an address or *.domain
      paths: [/checkout/**, /cart]
      always: true               # open all the time: visitors wait only once it is full
      active: 200                # 0: waiting_room's
      new_per_minute: 30         # 0: waiting_room's; -1: no bound
      queue: fifo                # "": waiting_room's
  except: [/assets/**, /api/health]
```

A room is open while the host's room is (by hand, `auto` or an event of
the host), while an event names it, and with `always` all the time.
`always` takes a host name or an address, not a `*.domain`: each host
has its own queue, and one open all the time on a `*.domain` would let
anyone make new queues by naming new hosts. Its
numbers that are left out are `waiting_room`'s, not the host's entry
under `hosts`: those are for the host's own room. A visitor holds a place
in each room separately, with a cookie of its own
(`tempeh_room_checkout`, which may not be the name of another of
tempeh's cookies), so one let into the host's room still waits at
the checkout if that is full. Requests for the checkout count only
there, never in the host's room.

`*` in a path stands for one segment, `**` (only at the end) for any
rest, none included, so `/checkout/**` holds `/checkout` too. A path is
in the first room of its host that holds it: the rooms of the exact host
name first, then those of the longest `*.domain`, each host's in the
order listed. Up to 100 rooms with 20 paths each.

The paths are matched the way an upstream might read them: case aside,
dot segments resolved, `//` and `\` taken as `/`, `;` parameters
dropped, and escapes undone again for an upstream that decodes twice. Spelling `/Checkout//pay;x=1` does not get anyone past the
checkout's room.

Dot segments and `;` parameters are read in both orders. Most servers
resolve the dots first, so `/checkout/..;/x` is a checkout path to them.
Tomcat, Jetty and Spring drop the parameters first, so `/x/..;/checkout/pay`
is `/checkout/pay` to them. A path is in a room when either reading puts it
there. Case is folded the way a lenient router folds it, so `ſ` (long s)
counts as `s`.

`except` names the paths that wait in no room at all, of any host:
assets, a health check, a webhook. Unlike the rooms, it holds a path
only as written: same case, no dot segments, no `//`, `\`, `;` or `%`. Otherwise the path waits as it
would without it, so a spelling of a path that an upstream takes for
another can't slip past a room.

An event can hold a path room instead of the host's: `room: checkout`
in the event, with the room's `host` as written. Two events may hold
different rooms of a host at the same time, not the same one. A
decision in a path room has its name in `room.room`; the status, the
banner and `/v1/rooms` list each room as `host · name`.

On the dashboard, *Protect* → *waiting rooms* lists the rooms with their paths,
numbers and the events that name them, and sets, changes or takes one
out (an admin, with tempeh.yaml written). A room changed stays where it
stands in the list, so it keeps the paths it took first; to change the
order, move it in tempeh.yaml. One an event names is taken out only
after the event, and gets no other host while it is there. The paths
that never wait are one field under it. Or:

```sh
tempeh ctl room-paths set checkout -host shop.example.com \
  -paths /checkout/**,/cart -always -active 200 -per-minute 30
tempeh ctl room-paths
tempeh ctl room-paths except /assets/** /api/health
tempeh ctl room-paths off checkout
```

The rooms' cookies stay with tempeh: like its clearance and visitor
cookies, they are taken out of the requests it sends on, `tempeh_room`
and every cookie whose name starts with `tempeh_room_` (of rooms taken
out too).

## Watching it

While a room is open, the banner at the top of the dashboard says, under
it, how many are inside of how many it takes, how many wait, and about
how many are let in a minute, for each host it covers. *Protect* →
*waiting rooms* is their page: the rooms visited while
open (with `new_per_minute`, those let in over the last minute of how
many it may), and for every host what its upstream had at it, its median time to
the first byte and its share of failed answers over the last 30 seconds,
marked where `auto` would open the room, with `auto`'s thresholds above.
`GET /v1/rooms` (viewer) returns the same.

Under them, for the window and host picked, the rooms over time: the
most waiting at once, the visitors let in, and how long those let in
from the queue waited on average, each step. A visitor counts as let in
once, with the first request of its place, whether it came straight in
or its turn came; turned away counts requests, each one a room refused
with no ticket (`full` or `rejected`). The wait is measured on each
ticket, from when it was given to when its turn came. `/v1/stats` has
them per step and in `totals` (`room_waiting`, `room_let_in`,
`room_turned_away`, `room_wait_seconds`). A decision let in from the
queue says how long it waited, `room.waited`, in seconds.

Those let in, turned away and the wait are kept for the days too. How
many waited at once is read off the queues every ten seconds, for every
host all rooms together, and kept with the minutes only
(`stats.retention`): the window *all* leaves it out. Each worker reads
the queues of the hosts it serves; with Redis, the minute kept holds the
most any worker saw, so a host whose visitors reach only some workers
is still counted.

The queues are as this worker last read them, with Redis every worker's;
the upstream's figures are this worker's. Prometheus has
`tempeh_room_active`, `tempeh_room_capacity` and `tempeh_room_waiting`
per host and `room` (empty for the host's own). The decisions page finds those that waited with
`rule:waiting-room`.

## Turned off

A deployment that wants no waiting room at all sets
`features.waiting_room: false` in tempeh.yaml (see
[Turning features off](configuration.md#turning-features-off)). No request
waits then, a room left open lets nobody past the rules, and the
dashboard, the admin API, the MCP tools and `tempeh ctl` show nothing of
it. `waiting_room` stays checked, so turning it on again finds it as
written.

A room opened for a host before the switch stays listed until it ends or
is closed, marked as holding no one. It no longer stands in for an attack
mode on `*.domain` or every host. A room on `*.domain` or every host no
longer keeps an MCP client from challenging everyone on a host under it;
one a person opened for the host itself stays theirs. Proposed events
wait, and can be confirmed once the waiting room is on again.
