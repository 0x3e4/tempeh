# Routes and backends

`upstream` takes every request no route takes. A route takes the requests
for a host, or of them those its conditions pick, to a *backend*: a set of
addresses with a name, which several routes can share. Rules, bans,
challenges and stats apply to every route like to any other site.

```yaml
backends:
  api:
    upstream: [http://api-a:8080, {url: http://api-b:8080, weight: 2}]
    health: {path: /healthz}
  web:
    upstream: http://web:3000

routes:
  shop.example.com:
    - name: api                # what req.backend says for what it takes
      path: /api               # /api and below it, not /apiary
      methods: [GET, POST]
      backend: api
    - name: beta
      when: '"x-beta" in req.headers && req.headers["x-beta"] == "1" && cidr("10.0.0.0/8").containsIP(req.ip)'
      upstream: http://beta:3000   # an upstream of its own, as before
    - backend: web             # everything else of the host
  docs.example.com:            # one route, as before
    upstream: http://docs:80
```

### How a route is chosen

First the host, as before: its own name, else the closest `*.domain`. Hosts
without a key in `routes` go to `upstream`. Then the first route of the host
whose `path`, `methods` and `when` all hold, in the order listed. A route
without any of the three takes everything that reaches it.

When no route of the host holds, tempeh answers 404, *Nothing is served at
this address*, and the request goes nowhere. It counts for the client as an
upstream's 404 would, and the decision's reason says
`no route of the host takes this request`. A host meant to send everything
somewhere ends its list with a route without conditions.

### Route conditions

**`path`** is a prefix at segment boundaries: `/api` takes `/api` and
`/api/orders`, not `/apiary`. It is compared with letter case, and has to
be a plain path: no query, escapes, `;`, `*` or dot segments. With
`strip_prefix` the upstream gets the path without it (see
[Taking a path prefix off](#taking-a-path-prefix-off)).

**A path ambiguous for a route is refused.** tempeh picks the route by the
path normalized (escapes decoded, `//`, `./` and `../` resolved), and the
upstream gets the path as sent. A request under a route's path in the one
but not the other, such as `/api/..%2fadmin` or `/static/..%2fapi/orders`,
would be judged for one place and read by another. It is blocked, with the
reason `path ambiguous for the route at /api`. Escapes below the route's
path (`/api/caf%C3%A9`) are the upstream's business.

**`methods`** lists the methods it takes, in any case.

**`when`** is CEL over the request as it arrived. It may read:

| Variable | Fields |
|---|---|
| `req` | `ip`, `method`, `scheme`, `host`, `host_normalized`, `path`, `path_normalized`, `path_decoded`, `query`, `query_decoded`, `uri`, `proto`, `ua`, `headers`, `header_names`, `proxy` |
| `client` | `ip`, `country`, `asn`, `as_org`, `hosting`, `onion` |
| `tls` | `present`, `ja4`, `version`, `sni`, `alpn` |

A condition reading anything else fails to load. Nothing tempeh counts or
judges is there: a client's reputation or rate changes while it is served,
and moving it to another backend by it would make what happens impossible
to follow.

A header that may be missing is asked for with `in` first, as above:
`req.headers["x-beta"]` alone fails to evaluate for a request without it. A
`when` that fails to evaluate takes nothing; the decision's trace names it,
and `tempeh_route_errors_total` counts it.

> [!WARNING]
> What the client sends, the client chooses. A header or a cookie is no
> reason to trust anyone: a route to something internal needs more, such as
> `cidr(…).containsIP(req.ip)` above.

### Backends and route keys

A route names a backend (`backend: api`) or has an upstream of its own
(`upstream`, with `health`, `host`, `sni_from_host`, `tls_verify` and
`post_quantum` as in
[Services hosted elsewhere](quick-start.md#services-hosted-elsewhere) and
[Several upstreams](quick-start.md#several-upstreams)), not both. A backend takes the
same settings. Every route naming it shares its addresses, its health
checks and what each address has been through: one check per address,
however many routes.

| Key | What it does |
|---|---|
| `name` | What `req.backend` says for the requests it takes; default: the backend's name |
| `path`, `methods`, `when` | The conditions above; all must hold |
| `strip_prefix` | Takes `path` off before the request goes upstream ([Taking a path prefix off](#taking-a-path-prefix-off)) |
| `backend` | An entry of `backends`, in place of an upstream of its own |
| `upstream`, `health`, `host`, `sni_from_host`, `tls_verify`, `post_quantum` | An upstream of its own ([Post-quantum TLS](post-quantum.md#requiring-it)) |
| `timeout` | How long to wait ([Timeouts](#timeouts)); over its backend's |
| `balance` | How to spread requests over an upstream of its own ([Balancing](#balancing)) |

A route that names a backend can't set `host`, `health`, `sni_from_host`,
`tls_verify`, `post_quantum` or `balance` itself: they belong to the backend. Route and
backend names are lowercase letters, digits, `.`, `_` and `-`, up to 63. A
key a route doesn't have fails the load, so a typo can't leave a condition
out unnoticed.

### What routes give the rest of tempeh

- **`req.backend`** is the route's name (`""` for `upstream` and an
  unnamed route of its own) for every rule, as for
  `req.backend == "api" && req.method == "DELETE"`. The route is chosen
  before the rules run.
- **Decisions** record it. The dashboard's trace shows the route, and
  clicking it filters the decisions by it; so do `backend=` on
  `/v1/events` (`-` for `upstream`), `tempeh ctl events -backend api`, and
  a shared link to the decisions of a route.
- **tempeh's own requests** go where a visitor's GET would: robots.txt by
  the route the crawler's own GET of `/robots.txt` takes (a route for
  some user agents may serve another; none: no rules, as a 404 means), and
  an API's OpenAPI document by the route that takes its path.
- *configure* → *upstreams* and `tempeh ctl routes` list each route with
  its conditions; *system* → *status* and `tempeh ctl status` list each
  backend's addresses once.
- `tempeh_route_misses_total` counts the requests no route took.

### Route limits

A host has 1 to 100 routes, read on reload. Routes added on the dashboard
send a whole host to one address. Auth requests (nginx `auth_request` and
its kind) are never forwarded by tempeh, so routes don't apply to them and
`req.backend` stays empty.

## Timeouts

How long tempeh waits on an upstream, and on a visitor, can be set for
the main upstream, a backend and a route:

```yaml
upstream_timeout: {connect: 5s, response: 2m}   # the main upstream; read at startup

backends:
  app:
    upstream: [http://app-a:8080, http://app-b:8080]
    timeout: {connect: 2s, response: 30s, idle: 10m}

routes:
  shop.example.com:
    - path: /reports          # exports that take minutes to start
      backend: app
      timeout: {response: 10m}
    - path: /upload           # large files over slow links
      backend: app
      timeout: {read: 30m}
    - backend: app
```

| Timeout | What it bounds | Default | Range |
|---|---|---|---|
| `connect` | connecting to an address, and the TLS handshake | 30 s | 100ms to 5m |
| `response` | waiting on the upstream: its headers, or taking the body (paused while the visitor sends); not what follows the headers | 60 s | 1s to 24h |
| `read` | the visitor's request, from its first byte to the last of its body | `limits.read_timeout` (60 s) | 1s to 24h |
| `idle` | an upgraded connection (a WebSocket) carrying nothing either way | 10 m | 1s to 24h |

Where each is set:

- `connect` belongs to the addresses: `upstream_timeout`, a backend, or a
  route's own upstream.
- `response` and `idle`: `upstream_timeout`, a backend, a route.
- `read`: a backend, a route; for the main upstream, `limits.read_timeout`.

`upstream_timeout` is read at startup, like `upstream`; a backend's and a
route's on reload.

**A route takes its backend's** timeouts and replaces what it sets itself:
`/reports` above waits ten minutes on the same addresses, health checks and
connections as the rest of `app`. No second backend is needed for a slow
path.

**Past `response`** the visitor gets tempeh's 504, and the address counts as
failing. With several, it is left out for `upstream_fail_timeout`, and the
request goes to no second address, which would wait as long. Set it for the
slowest request that is still right, not lower.

**Past `read`** the request is not taken: a body that stalls is cut off, and
the upstream never sees half of it. HTTP/3 holds `read` and
`limits.read_timeout` like HTTP/1.1 and HTTP/2.

**An upload slower than `response`** is the visitor's time: the wait on the
upstream pauses while tempeh waits for the next part of the body, so a
slow upload within `read` gets its answer and counts against no address.
An upstream that stops taking the body, or does not answer once it has
it, is given `response`. An upstream that gives a slow body only so long itself
(nginx's `client_body_timeout`, Apache's `mod_reqtimeout`) and closes is
not counted against either.

**`idle`** closes a WebSocket on which neither side sent anything for that
long; a byte either way starts it over. Unset, it is 10 minutes: a
WebSocket left behind would otherwise hold its connection to the upstream
for good. An app that pings (every 30 s, say) keeps its connections, and
the ones left behind go. An app whose WebSockets stay silent for longer
needs an `idle` of its own, up to 24 hours. An `idle` of `0s` is unset
too. Earlier versions kept a silent WebSocket open until either side
closed it.

> [!NOTE]
> Rolling updates stop a worker after `listen.drain` (5 s): a request still
> waiting on a long `response` there is cut. Give `drain` as long as the
> longest request that must finish, or retry those in the client.

## Balancing

How requests spread over an upstream's addresses is set with `balance`
on a backend or a route's own upstream, and `upstream_balance` for the
main upstream:

```yaml
upstream_balance: {method: least_conn}

backends:
  app:
    upstream: [http://app-a:8080, http://app-b:8080, {url: http://app-c:8080, weight: 2}]
    health: {path: /healthz}
    balance:
      method: least_conn   # or round_robin, the default
      slow_start: 30s      # an address that comes back takes over its share in 30s
      sticky: cookie       # or client; none by default
```

| Setting | What it does | Default |
|---|---|---|
| `method: round_robin` | in turn, by weight, as in [Several upstreams](quick-start.md#several-upstreams) | the default |
| `method: least_conn` | the address with the fewest requests in flight for its weight | |
| `slow_start` | an address that comes back takes its share over this long, 1s to 1h | 0: all at once |
| `sticky: cookie` | keeps a visitor on one address by a cookie | none |
| `sticky: client` | the same by the client's address, for clients without cookies | none |
| `cookie` | the sticky cookie's name, not one of tempeh's own | `tempeh_srv`; `tempeh_srv_` and the backend's name for a backend; for a route of its own, one named after the host and the route's `name` when no other route of the host has it (a route naming a backend counts by the backend's name), else its place in the list |

`upstream_balance` is read at startup, like `upstream`; a backend's and a
route's on reload. A route naming a backend takes the backend's balance; a
route with an upstream of its own has `balance` of its own.

**`least_conn`** counts three requests in flight at weight 3 as one at
weight 1. A request counts until its response is done: a download or a
stream to its end, a WebSocket until it closes. Ties go in turn.

Each worker counts its own requests in flight, as nginx does: behind a load
balancer that spreads clients over workers, each spreads its share. A count
across workers would always be behind.

**`slow_start`** applies to an address that comes back from a failed request
or a failed health check. Its share of its weight grows from a twentieth to
all of it. In turn, it takes its turn that often; by `least_conn`, it takes
that share of the others' requests in flight. It does not apply at tempeh's
start: every address is new then.

**`sticky: cookie`**: a visitor's first answer sets a cookie that names the
address that gave it, and the visitor's requests go there for as long as it
is in use. Once it is left out, another takes them and the cookie changes.

The cookie holds a MAC of the address under the key the workers share (the
challenge key), not the address. So it is the same on every worker, and
nobody can find the address from it: a visitor stays put across workers and
restarts. It is `HttpOnly` and `SameSite=Lax`, ends with the browser
session, and never reaches the upstream. Rename it with `cookie` if tempeh's
name should not show.

**`sticky: client`** keys on the client's address, an IPv6 client by its
/64. Every address scores each client and the highest takes it (rendezvous
hashing): an address that leaves moves its own clients and nobody else's,
and weights count.

How these go together:

- **Sticky takes precedence** over the method, and slow start does not hold
  it back: a visitor whose cookie names an address that just came back goes
  there. `sticky: client` sends a client to the address it scores highest
  at once.
- **Backups** stay backups: they take requests only while every other
  address is out, sticky or not.
- *system* → *status* and `tempeh ctl status` show each address's requests
  in flight and, during a slow start, the share it takes, and how many
  of the connections its requests took were kept open from one before
  (`tempeh_upstream_connections_total`): reused, they spare the upstream
  a TCP and TLS handshake each.

## Draining and maintenance

An address can be taken out of service before it is updated or rebooted,
and put back after, from *system* → *status*, `tempeh ctl servers` or
`POST /v1/servers`, by an operator:

```sh
tempeh ctl servers drain http://app-a:8080 -reason "kernel update"
tempeh ctl servers                       # what is held, by whom, since when
tempeh ctl servers maintenance http://app-a:8080 -for 2h
tempeh ctl servers ready http://app-a:8080
```

| State | New requests | Visitors stuck to it (`sticky: cookie`) | Requests in flight |
|---|---|---|---|
| `drain` | none, unless no other address of the upstream may take them | still go there | finish |
| `maintenance` | none | go elsewhere, and their cookie changes | finish |
| `ready` | as before, with a [slow start](#balancing) if it has one | as before | |

- **An address is a machine and a port** (`http://app-a:8080`). Held, it is
  held in every upstream that has it (the main one, backends and routes),
  on every worker, through the data volume or Redis. Path and credentials
  are no part of it; an address no upstream has is refused.
- **Watching a drain.** *system* → *status* shows *draining, 3 in flight*
  until the last request is done, then *drained*: the address can go. A
  WebSocket counts until it closes. `tempeh_upstream_in_flight` says the
  same on `/metrics`, per worker.
- **`-for`** (`ttl`, a minute to a week) ends the hold by itself: the
  address takes requests again, with its slow start. Without it, it stays
  held until someone sets it ready.
- **Health checks go on** while it is held, so *system* → *status* says
  whether it passes before it is put back.
- **On record.** Each change is in the audit log with who made it and why,
  and the address shows who holds it, since when and until when.
  `tempeh_upstream_held` is 1 for each address held.

**The last address is guarded.** Holding the last address of an upstream
that takes new requests (no backup, not held) is refused with 409 and the
upstreams it would leave without one, unless asked again (`-force`; the
dashboard asks for a second press). Backups take requests while every other
address is held. Every address in maintenance gets 503 with
`Retry-After: 30`; drained ones still take requests as the last resort.

## Taking a path prefix off

An app that knows only its own paths (`/orders`, `/login`) can sit under
a prefix of the site with `strip_prefix`: tempeh takes the route's `path`
off before the request goes upstream, and puts it back on what comes back.

```yaml
routes:
  shop.example.com:
    - path: /api
      strip_prefix: true
      upstream: http://api:8080/v2   # /api/orders reaches it as /v2/orders
    - upstream: http://web:3000
```

`strip_prefix` needs a `path` other than `/`. The rules, the decisions and
the stats keep the visitor's path.

| The visitor sends | The upstream gets |
|---|---|
| `/api/orders?page=2` | `/orders?page=2`, after the path of its URL if it has one (`/v2/orders?page=2`) |
| `/api`, `/api/` | `/` |

| The upstream answers | The visitor gets |
|---|---|
| `Location: /welcome`, or the same on the site's own name | `Location: /api/welcome` (`Content-Location` too) |
| a redirect to another site | the same, unchanged |
| `Set-Cookie: …; Path=/` | `Path=/api` |
| `Set-Cookie: …; Path=/cart` | `Path=/api/cart` |

**On the way up,** escapes stay as the visitor sent them.
`X-Forwarded-Prefix: /api` tells an app that writes its own links where it
is mounted (Spring, ASP.NET and many others read it). A visitor's own is
dropped; a trusted proxy's comes first.

**Cookies stay with their route.** A cookie for `Path=/` would reach every
backend of the host: the app's session in another app's hands. A cookie
without a Path holds for the directory of the request it came with: `/api`
for an answer to `/api/x`, already the route's, but `/` for an answer to
the bare `/api`. So there tempeh gives it `Path=/api`. An empty or relative
Path counts as none, as browsers read it.

**An app that knows its prefix** (from `X-Forwarded-Prefix`) and sends paths
under it already is left alone: a redirect to `/api/known` stays
`/api/known`. An app whose own paths begin with the prefix (`/api/api/…`)
is the one case this guesses wrong.

**Not rewritten:** links in pages, scripts and styles. An app that writes
absolute links (`<a href="/orders">`) needs a base path of its own, or
`X-Forwarded-Prefix`; one with relative links works as it is.

**An API behind the route** has its OpenAPI document fetched without the
prefix (`/api/openapi.json` asks the upstream for `/openapi.json`), and its
paths counted from the prefix: a document whose server is `/` covers
`/api/orders` as `/orders`.

---

