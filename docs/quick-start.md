# Quick start

Four steps: install tempeh, start it, check that it decides as it should,
then choose where it sits in front of your sites. After
[Next steps](#next-steps) come the example stack's profiles and endpoints,
and the reference for running tempeh as the first hop.

> [!NOTE]
> Requires Docker and Docker Compose. Kernel blocking needs a Linux host.

## On your own host

The setup assistant asks how tempeh should run and writes the files for it:

```sh
./setup.sh                       # a few questions, each with a default; writes compose.yml, config/ and .env
docker compose up -d --build
```

Each question has a default, which Enter takes. It asks about:

- one instance, a cluster of 2 to 9 workers, or workers on several hosts
  that share their state through Redis (Valkey);
- a CDN in front (Cloudflare with its SSL/TLS mode, CloudFront, Fastly,
  Bunny or another): its proof, with a secret made for it, its list kept
  current, and, if you want, requests that go round it refused;
- where TLS ends (at tempeh, at Caddy with automatic certificates, or at a
  proxy of yours in front), and the load balancer that follows;
- your upstream and the Docker network it is on, the ports and the site
  names;
- the dashboard, a secret for the login proxy in front of it, and whether
  tempeh writes its changes into
  [tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml) (`config/tempeh/`, by default);
- GeoIP, kernel blocking, alerts, and this documentation as a site of its
  own;
- the image: built from this folder, or a
  [ready-made one](releases-and-security.md#images).

`./setup.sh --defaults` takes every default: two workers behind HAProxy, a
self-signed certificate and a demo site. Run it again to change your
answers. It keeps a backup of every file it replaces (`<file>.bak-<time>`).
At the end it checks the new `compose.yml` with `docker compose` and prints
the next steps, with the commands for the setup you chose.

## Or try the example stack

To try tempeh as it is, with a demo site behind it:

```sh
cp compose.yml.example compose.yml
docker compose up -d --build     # :8080 (HTTP) and :8443 (HTTPS): HAProxy, two tempeh workers, nginx
scripts/demo.sh                  # send normal and malicious requests
docker compose exec tempeh-a tempeh ctl events
docker compose exec tempeh-a tempeh ctl why <request-id>
scripts/rollout.sh --build       # later: rebuild and update the workers one at a time, without downtime
```

Before you run `setup.sh` in the same folder, remove the example and its
data with `docker compose down -v`: it holds the same ports, and its bans
would carry over.

[Default endpoints](#default-endpoints) lists where everything answers, and
[Optional profiles](#optional-profiles) adds monitoring, kernel blocking,
alerts and these docs.

The image build downloads the SigmaHQ web rules and builds this
documentation, which the dashboard serves (`--build-arg SIGMA_SYNC=false
--build-arg DOCS=off` for an offline build). They run in shadow mode until the runtime sync brings
them ([Keeping the SigmaHQ rules current](sigma-rules.md#keeping-the-sigmahq-rules-current)).
State (events, bans, the admin token) lives in the `/data` volume, which both
workers share.

## Check that it works

Both setups publish the first worker's admin API on `127.0.0.1:9000`.
`/healthz` there needs no token and answers `ok` (`503 draining` while the
worker stops):

```sh
curl http://127.0.0.1:9000/healthz
```

Then send some traffic through it and look at what tempeh decided:

- `scripts/demo.sh` sends normal and malicious requests and prints the
  status code of each. It goes to `http://localhost:8080`, the example
  stack. For a setup of `setup.sh` give it your address, such as
  `scripts/demo.sh http://localhost` for port 80.
- `tempeh ctl events` lists the decisions. Either worker shows every
  decision; see [Several workers](several-workers-updates-without-downtime.md#several-workers-updates-without-downtime).
- `tempeh ctl why <request-id>` explains one. A refused request names its
  id as the *Reference* on its page, and in `X-Tempeh-Request-Id`.

> [!NOTE]
> The demo sends every request from the same address, so reputation builds
> up and the later requests get blocked even when they would pass on their
> own. That escalation is intended.

## Next steps

Choose where tempeh sits:

| Your setup | Read |
| --- | --- |
| tempeh takes the traffic first and passes it to your reverse proxy | [In front of your reverse proxy](#in-front-of-your-reverse-proxy), then [Several sites, one certificate each](#several-sites-one-certificate-each) |
| Your reverse proxy stays the entry point and sends some sites through tempeh | [Behind your reverse proxy](behind-your-reverse-proxy.md#behind-your-reverse-proxy) |
| Your reverse proxy keeps forwarding and only asks tempeh about each request | [Auth requests](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy) |
| Several workers, updates without downtime | [Several workers](several-workers-updates-without-downtime.md#several-workers-updates-without-downtime) |

Before tempeh faces the internet, go through
[Running it for real](running-it-for-real.md#running-it-for-real). How tempeh judges a request is
in [How a decision is made](how-a-decision-is-made.md#how-a-decision-is-made), and every key is in
[Configuration](configuration.md#configuration).

## Optional profiles

| Profile | Adds | Command |
| --- | --- | --- |
| `monitoring` | Prometheus and Grafana with the tempeh dashboard | `docker compose --profile monitoring up -d` |
| `kernel` | the nftables enforcer (Linux host) | `docker compose --profile kernel up -d` |
| `notify` | apprise-api for alerts | `docker compose --profile notify up -d` |
| `docs` | this documentation as a site of its own, at http://127.0.0.1:8000 (the dashboard has it under `docs/` anyway) | `docker compose --profile docs up -d --build` |

## Default endpoints

These are the example stack's. `setup.sh` suggests ports 80 and 443, and a
single instance there is called `tempeh`.

| Service | URL |
| --- | --- |
| tempeh (HTTP, through `lb`) | <http://localhost:8080> |
| tempeh (HTTPS, self-signed in the demo) | <https://localhost:8443> |
| Admin API of `tempeh-a` / `tempeh-b` (localhost only) | <http://127.0.0.1:9000>, <http://127.0.0.1:9001> |
| Health check | <http://127.0.0.1:9000/healthz> |
| Grafana (`monitoring`, admin/admin) | <http://127.0.0.1:3000> |
| Prometheus (`monitoring`) | <http://127.0.0.1:9090> |
| apprise-api (`notify`, internal) | `http://apprise:8000` |

## In front of your reverse proxy

> [!IMPORTANT]
> tempeh has to be the first hop that terminates TLS, otherwise it cannot
> compute JA4. Point your DNS or port forwarding at tempeh and set
> `upstream` to your reverse proxy.

```yaml
# tempeh.yaml
upstream: "http://127.0.0.1:8081"   # nginx, now listening only locally
trusted_proxies: []                  # empty while tempeh is the first hop
```

If a CDN or load balancer sits in front, list it in `trusted_proxies` and,
if it can compute JA4, set `ja4_header`. A request it forwards for a client
takes nothing from the connection. A CDN that opens its own TLS connection
to tempeh (Cloudflare with tempeh as the origin) shows tempeh its own
handshake, TCP stack and HTTP/2 settings, not the visitor's, so the checks
on those stay quiet. For Cloudflare, `trusted_proxies: [cloudflare]` takes
its ranges, and `origin_lock` refuses what goes round it (see [Behind a
CDN](behind-a-cdn.md#behind-a-cdn)).

**What your proxy gets.** tempeh sets these headers on every request it
passes on, for nginx to log or route on:

| Header | Value |
| --- | --- |
| `X-Forwarded-For` | the client's address; a chain from `trusted_proxies` is kept, and the peer added |
| `X-Real-IP` | the client's address as tempeh resolved it |
| `X-Forwarded-Host`, `X-Forwarded-Proto` | the request's host and scheme |
| `X-Tempeh-Request-Id`, `-Score`, `-Category`, `-JA4` | tempeh's decision; `-JA4` only when there is one |
| The client's country, `True-Client-IP`, a pseudo IPv4 | where `network` asks for them ([Network](network.md#what-the-upstream-is-told)) |

**What a client sends that never arrives:**

- its own `X-Tempeh-*` headers;
- the same, or the ones tempeh sets, spelled with `_` (`X_Real_IP`, which
  Puma, Gunicorn or Werkzeug read as `X-Real-IP`);
- from a peer not in `trusted_proxies`, the headers through which proxies
  tell apps the client or the URL (`True-Client-IP`, `CF-Connecting-IP`,
  `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Port` and the like);
- `Upgrade: h2c`: the HTTP/2 connection it asks for would carry requests
  tempeh never sees.

<details>
<summary>Every header dropped from a peer not in trusted_proxies</summary>

`True-Client-IP`, `X-Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`,
`Fastly-Client-IP`, `X-Cluster-Client-IP`, `X-Original-Forwarded-For`,
`X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Server`,
`X-Forwarded-Ssl`, `X-Original-URL`, `X-Rewrite-URL`, `CF-IPCountry`,
`CloudFront-Viewer-Address` and `CloudFront-Viewer-Country`. Through a
CDN named in `trusted_proxies`, the same go, but for the ones that CDN
sets itself (see [Behind a CDN](behind-a-cdn.md#several-cdns)).
`Forwarded` and the `X-Forwarded-*` headers in the table above are always
tempeh's own.

</details>

On nginx, trust the header from tempeh only (see
[`deploy/nginx.conf`](../deploy/nginx.conf)):

```nginx
set_real_ip_from 127.0.0.1;   # the address tempeh connects from
real_ip_header   X-Forwarded-For;
```

To keep your reverse proxy as the entry point and send only some sites
through tempeh, see [Behind your reverse proxy](behind-your-reverse-proxy.md#behind-your-reverse-proxy).

## HTTP/3

As the first hop, tempeh can serve HTTP/3 (QUIC) on the UDP side of the
HTTPS port. It needs `listen.https`, and is read at startup:

```yaml
listen:
  https: ":443"
  http3: true          # QUIC on 443/udp
  http3_port: 443      # the public UDP port Alt-Svc names (default: listen.https's)
  http3_retry: 200     # above this many new connections a second, clients prove their address first
```

Browsers find it through `Alt-Svc: h3=":443"; ma=86400` on HTTPS answers,
and switch to HTTP/3 for their next requests. An upstream's own `Alt-Svc`
is still dropped. A worker that drains stops announcing it.

HTTP/3 requests go through the same rules, limits, challenges and body
checks as HTTP/1.1 and HTTP/2, with the JA4 of the QUIC handshake
(`q13d…`), so `client.ua_tls_mismatch` works there too. There is no `h2.*`
or `h1.*` for them.

**In Docker,** publish the port for UDP too (`"443:443/udp"`), or run on the
host network. quic-go asks for larger UDP buffers than Linux allows by
default; raise `net.core.rmem_max` and `net.core.wmem_max` (7.5 MB) if it
warns.

- **No 0-RTT.** Early data can be replayed (a POST would run twice), so
  tempeh does not take it.
- **Retry under load.** Above `http3_retry` new connections a second, a
  client must answer a Retry (one round trip) before tempeh keeps any state
  for it, so spoofed packets cannot fill it up. `0` asks every client.
- **Several workers** each bind the port with `SO_REUSEPORT` (Linux), on
  the host network, and the kernel spreads clients over them. A rolling
  update keeps HTTP/3 up, and client addresses stay real.

A UDP load balancer that rewrites addresses would hide the client from
tempeh; there is no PROXY protocol for QUIC. QUIC and HTTP/3 come from
[quic-go](https://github.com/quic-go/quic-go); the Go standard library has
none yet.

## Several sites, one certificate each

tempeh doesn't route by site. It keeps `Host` and sends every request to
`upstream`, and your reverse proxy routes by name as before. What tempeh
needs per site is the certificate. A client gets:

1. the certificate for the name it asks for (SNI);
2. else one whose wildcard covers that name;
3. else `tls.cert`;
4. else the first certificate loaded.

```yaml
# tempeh.yaml
tls:
  cert: /certs/default/fullchain.pem   # optional: for clients that ask for no name, or an unknown one
  key:  /certs/default/privkey.pem
  certificates:                        # a pair per site...
    - {cert: /certs/shop/fullchain.pem, key: /certs/shop/privkey.pem}
  dir: /etc/letsencrypt/live           # ...or every subdirectory with fullchain.pem and privkey.pem
  reload: 1m                           # how often the files are checked; 0: only on config reload
```

With certbot, mount all of `/etc/letsencrypt` read-only. The files in
`live/` are links into `archive/`.

```yaml
# compose.yml
services:
  tempeh:
    volumes:
      - /etc/letsencrypt:/etc/letsencrypt:ro
```

The image runs as uid 65532, and certbot leaves the keys readable by root
only. Give that group read access with a deploy hook:

```sh
#!/bin/sh
# /etc/letsencrypt/renewal-hooks/deploy/tempeh.sh (chmod +x)
chgrp -R 65532 /etc/letsencrypt/live /etc/letsencrypt/archive
chmod -R g+rX /etc/letsencrypt/live /etc/letsencrypt/archive
```

certbot runs it after each renewal. Run it yourself once, and again after
adding a site. Without it, tempeh doesn't start (`permission denied`).

**Renewals need no restart.** tempeh checks the files every `tls.reload` and
on every config reload (`tempeh ctl reload`, SIGHUP):

| What it finds | What tempeh does |
| --- | --- |
| A renewed certificate, or a new site in `tls.dir` | serves it |
| A half-written renewal (the new chain is in, its key isn't yet) | keeps the previous certificate until both match |
| A renewal it can't read | keeps the previous certificate |
| A certificate that doesn't load | on a config reload: fails the reload, and the certificates served so far stay; at startup: stops |
| Several certificates for one name (RSA and ECDSA, or an old one and its renewal) | gives the client the newest one it supports |

**Issuing** stays outside tempeh. Use certbot or acme.sh with the DNS
challenge, or the HTTP challenge: its requests reach your proxy through
tempeh's HTTP listener like any other. If validation fails, look for
`/.well-known/acme-challenge/` in `tempeh ctl events`.

**Expiry** is in `/metrics` as `tempeh_tls_certificate_expiry_seconds`. An
alert on `tempeh_tls_certificate_expiry_seconds - time() < 14 * 86400`
catches a renewal that stopped working.

## Services hosted elsewhere

`upstream` is where requests go by default. `routes` send a host somewhere
else, such as a service another company runs for you, and tempeh's rules,
bans, challenges and stats apply to it like to any other site:

```yaml
# tempeh.yaml
routes:
  status.example.com:
    upstream: "https://example.statuspage.example"
    host: upstream                 # it knows itself by its own name
  docs.example.com:
    upstream: "https://docs-host.example"   # it has docs.example.com as a custom domain
    sni_from_host: true
  "*.preview.example.com":
    upstream: "http://10.0.0.5:8080"
```

| Option | What it does |
|---|---|
| `upstream` | Where the host's requests go: `http://` or `https://`, with an optional path. |
| `host` | The `Host` the upstream gets. Empty keeps the visitor's, `upstream` sends the upstream's own name, and anything else is sent as it is. |
| `sni_from_host` | Asks for the `Host` above in the handshake and checks the certificate against it, instead of the name in `upstream`. |
| `tls_verify` | `upstream_tls_verify` for this route. |
| `post_quantum` | `upstream_post_quantum` for this route: `require` refuses an upstream that cannot agree a post-quantum key exchange ([Post-quantum TLS](post-quantum.md#requiring-it)). |
| `guarded` | Every connection to its addresses is checked, as for a route added on the dashboard (below), which writes it. |

Point the host's DNS at tempeh. Keys are host names or `*.domain`, which
stands for the subdomains and not for the domain itself. A name of its own
wins over `*.domain`, and the closest `*.domain` over a wider one. Hosts
without a route go to `upstream`. A reload takes up changed routes.

A host can also send its requests to several places by path, method or a
condition: see [Routes and backends](routes-and-backends.md#routes-and-backends).

Things to know about a service you don't run yourself:

- **`host` changes what the service sees.** tempeh turns a redirect to that
  name back into one to the visitor's, so visitors stay behind tempeh. It
  doesn't change cookies with a `Domain`, or links in pages.
- **It gets what your own upstream gets:** the visitor's address in
  `X-Forwarded-For` and `X-Real-IP`, and the `X-Tempeh-*` headers. tempeh's
  own cookies are not forwarded.
- **The way around tempeh stays open.** Anyone who knows the service's own
  address can skip tempeh, unless the service only accepts your traffic.

### Routes added on the dashboard

With `dashboard.actions` on, *configure* → *upstreams* adds and removes
routes, as do `POST /v1/routes` and `tempeh ctl routes`. Adding a route also
serves its host when `hosts` lists names. The *Hosts* list says where each
name goes: the local proxy (`upstream`) or a route's upstream.

Where they are kept:

- **Where tempeh may write its config file,** they are
  [written into tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml) as `routes.<host>`
  and take effect at once. The form there replaces a host's single route;
  a host's routes by path, method or condition, and backends, are edited
  in the [editor](#editing-routes-and-backends-on-the-dashboard).
- **Otherwise** they are kept in `routes.json` next to `state.bans_file`,
  shared by all workers. A route in tempeh.yaml for the same host wins and
  stays fixed.

The page asks for a *site* and the *server* it goes to: an address
(`203.0.113.10`) or a URL (`origin.example.net`,
`https://origin.example.net:8443`; without a scheme it is https). As a CDN
does with an origin, a server given as an address is asked for the site
(`Host: shop.example.com`) and has to show a certificate for the site: the
route gets `sni_from_host`.

A line under the form says what the route will do. It warns when the server
is the site itself: once the site's DNS points to tempeh, tempeh would call
itself. Visitors only ever see tempeh. The server's address stays out of
their browser, and a redirect to the server's own name is turned back into
the site's.

A route added there can reach whatever tempeh can, but not:

- link-local addresses (`169.254.169.254`, `fe80::/10`) and the cloud
  metadata addresses outside them (`fd00:ec2::254`, `100.100.100.200`),
  where clouds hand out the instance's credentials;
- loopback, which in a container is tempeh itself;
- tempeh's own ports (`listen`, `admin.listen`, `dashboard.listen`) on any
  address of its host, where the dashboard answers without a login;
- multicast and unspecified addresses.

A name is checked for every address it resolves to when the route is added,
and every connection is checked again when it is made, its health check's
too, so a name that resolves to something else later is caught too. The
route carries `guarded: true` in tempeh.yaml for that, and keeps it when
the dashboard changes it. A route or backend written by hand without it
may go anywhere, loopback included.

`upstream_allow` lets guarded routes reach an address anyway, such as an
app beside tempeh. It takes an address with a port, an address (all its
ports) or a network, no names, since the check comes after a name is
resolved. One of tempeh's own ports opens only to an entry with that very
address and port, never to an address or a network, and a network of
everything (`0.0.0.0/0`) is refused. Only tempeh.yaml sets it, by hand; the
dashboard never writes it, but takes it into account when a route is added.
A reload takes it up, and guarded upstreams then connect afresh.

```yaml
upstream_allow: ["127.0.0.1:3000", "[::1]:3000"]
```

### Editing routes and backends on the dashboard

Admins edit a host's routes, by path, method or a condition, and the
backends, on *configure* → *upstreams*: *edit* beside a site, *edit its
routes* for a new one, and *Backends* below. The editor shows the routes
as tempeh.yaml has them, one card each, in the order they are tried.

- **Check** says what a save would do, changing nothing: the lines of
  tempeh.yaml that change, the YAML, and warnings about a route that is
  never reached, requests no route takes (404), a backend no route names.
  What tempeh would not load is refused with why, as at a reload.
- **Try a request** says which route a request takes now and with the
  draft: a method, a path with its query, headers, the client's address
  and country. And a check tries the draft on the recent requests for the
  site this worker has in memory: how many would reach another backend or
  addresses, none (404), or be refused, with some of them. A route moved
  in the list moves no request that still reaches the same place. Their headers are as the
  decisions keep them (some redacted, long ones cut), so a condition on a
  header value may pick otherwise there.
- **Earlier versions** of the site's routes, or a backend, come from the
  versions of tempeh.yaml kept in the config history (the newest 50 of
  all changes): each as it was before a change of it. One taken becomes
  the draft, checked and saved as any other, its URLs' passwords
  included.
- **Save** writes the host's routes, or the backend, as a whole, on what the
  editor read: one someone changed meanwhile, by hand or on another page,
  is refused, and opening it again shows it as it is now. Comments inside
  that entry of tempeh.yaml do not survive the save; the rest of the file
  stays as it was.
- **Addresses the dashboard gives** carry `guarded: true`, so every
  connection to them is checked (see above). A route keeps the file's flag
  while its addresses stay exactly as they were.
- **A URL with a password or a query** is shown without them, and keeps
  them while its line is left as it is.
- **The site the dashboard is opened under** asks for its name typed
  before a save, and a backend its routes name for the backend's. The page
  then confirms the change through the new route; if that does not come
  back to tempeh within a minute (the dashboard is no longer reachable
  through it), the change is undone. The confirmation may reach any
  worker: with `cluster.redis`, or a data volume they share, the one that
  saved finds it. `tempeh ctl` over the admin port stays the way back in.
- **After a save** the page says on how many workers the change is in
  force, from their heartbeats with `cluster.redis`, and which are behind;
  the audit log says why.

Where tempeh does not write tempeh.yaml, the editor still checks, and
gives the YAML to paste into the file. A `…` in it stands for a password, token or
query a URL has in the file: keep those lines from the file. The API is
`GET /api/routes/{host}/source`, `POST /api/routes/{host}/plan`,
`PUT /api/routes/{host}`, `POST /api/routes/{host}/try`,
`GET /api/routes/{host}/versions`, the same under `/api/backends/{name}`
(with `DELETE` for a backend no route names), and
`GET /api/routing/workers`; under `/v1/` with an admin token too.

`tempeh ctl` does the same over the admin port, the way back in when a
change locked the dashboard out:

```sh
tempeh ctl routes show shop.example.com            # the routes as YAML, with their version
tempeh ctl routes plan shop.example.com routes.yaml  # what a save would do
tempeh ctl routes set shop.example.com routes.yaml   # save (- reads standard input)
tempeh ctl routes versions shop.example.com        # earlier versions
tempeh ctl routes restore shop.example.com tempeh.yaml.20261120T114407.033281153Z
tempeh ctl backends show|versions|plan|set|restore|rm api …
```

`show` writes what `set` reads back: the routes as under `routes.<host>`,
a URL with a password or query as a `secret:` token that brings that URL
back, and a first line with the version it was read at. `set` on that
file is refused once someone changed the routes since (`-version` gives
one for a file written by hand; without any, it saves on what is in
effect). A key `set` does not know is refused, not left out.

## When an upstream's certificate is expired

By default tempeh checks an `https://` upstream's certificate like a browser
does. `upstream_tls_verify`, or `TEMPEH_UPSTREAM_TLS_VERIFY` in `.env`, loosens
that, and `tls_verify` does the same per route:

| Value | Chain | Name | Dates |
|---|---|---|---|
| `full` (default) | checked | checked | checked |
| `ignore_expiry` | checked | checked | an expired certificate passes |
| `off` | not checked | not checked | not checked |

Use `ignore_expiry` for a certificate that ran out: anyone in between still
needs a certificate that is valid for the name, even if an old one.

A self-signed certificate needs `off`, which trusts whatever answers. Keep
it to a network you control, never to a route over the internet. tempeh
warns about both at startup.

This is only about the way to the upstream: visitors still get tempeh's own
certificates.

## Several upstreams

tempeh can send its requests to several addresses that serve the same
sites, two nginx or two app servers, and keep the sites up while one is
down, with no load balancer in between:

```yaml
upstream:
  - {url: "https://10.0.0.11:443", weight: 3}   # three requests to the next one's one
  - https://10.0.0.12:443
  - {url: "https://10.0.0.13:443", backup: true}  # only while both others are out
upstream_fail_timeout: 10s     # how long an address a request failed at is left out
upstream_health:               # optional: ask each address on its own
  path: /healthz
  interval: 5s
  timeout: 2s
  fall: 3                      # failures in a row to leave it out
  rise: 2                      # passes in a row to take it back

routes:
  shop.example.com:
    upstream: [http://app-a:8080, http://app-b:8080]
    health: {path: /health, status: [200]}
```

### Weights and backups

Requests take the addresses one after the other, `weight` (1 to 100,
default 1) times each, spread out rather than in runs: weights 3 and 1 give
a, a, b, a. Each address keeps its own connections open. `upstream_balance`
picks another way, the fewest requests in flight, a slow start and sticky
visitors: see [Balancing](routes-and-backends.md#balancing).

An upstream has at most 32 addresses, each listed once. All of them need
the same path, as a request keeps its own whichever address it goes to.

Backups (`backup: true`) take requests only while every other address is
out, in the order listed. At least one address is no backup.

`TEMPEH_UPSTREAM` takes several addresses, comma separated (weight 1, no
check). Routes added on the dashboard have one address.

### When an address fails

An address a request fails at is left out for `upstream_fail_timeout` (10s,
1s to 10m): one that refuses the connection, breaks it or does not answer
in time. Then it gets requests again, and an answer brings it back. While
every address is out, the one that may be tried again soonest is tried
rather than none.

A request whose body ends on the client's side (the
[body limits](request-bodies.md#request-bodies) refuse the rest, or the client stops
sending) leaves no address out.

The next address takes over a request the first never got (it could not
connect), and a GET, HEAD or OPTIONS without a body that got no answer. A
request with a body is never sent twice, since the first address may have
read it: it gets tempeh's 502, and the next request goes elsewhere. A
request that timed out is not tried again either, as the next address
would wait as long.

### Checking each address

Without a health check, an address counts as down only while requests fail
there. With one (`upstream_health`, or `health` on a route), a dead address
is out before a visitor finds it. The check asks each address for `path`
every `interval`, and leaves it out once it failed `fall` times in a row,
until it passed `rise` times:

| Key | What it does | Default |
|---|---|---|
| `path` | what the check asks for; it starts with `/` | empty: no check |
| `interval` | how often, 1s to 10m | 5s |
| `timeout` | how long an answer may take, 100ms up to `interval`; no answer in time is a failure | 2s |
| `status` | the statuses that pass | any 2xx or 3xx |
| `fall` | failures in a row to leave the address out, 1 to 10 | 3 |
| `rise` | passes in a row to take it back, 1 to 10 | 2 |
| `host` | the Host it sends | the one a route sends (`host:` on the route), else the address's own name |
| `port` | another port of each address to ask | the address's own |

Any of these keys without a `path` is refused. An address's own name as
the Host is what nginx answers in its default server.

**What to point the check at.** It is the same request to whatever
answers, so what counts is a path that answers 200 while the address can
serve, and is cheap:

| Behind tempeh | Health check |
|---|---|
| nginx | no path of its own: add `location = /healthz { access_log off; return 200; }` to the server the check reaches (its `host`, or the default server) |
| HAProxy | `monitor-uri /healthz` in the frontend; it answers 503 while `monitor fail` holds, say when no backend is left |
| Traefik | `--ping=true` serves `/ping` on its own entry point (port 8080): `{path: /ping, port: 8080}`, or `--ping.entryPoint=web` for the main port |
| Caddy | `respond /healthz 200` in the site the check reaches |
| An app | its own health endpoint, which also says whether its database answers |

A check through a proxy says the proxy is up, not the app behind it; a
path the proxy passes on (an app's health endpoint) says both.

**Across a reload,** an upstream whose settings did not change keeps what
it knows: the addresses that are out or warming up, the requests in
flight, its connections. A reload that changes one route, or only rules,
resets no other. One that changed gets a fresh start, and the one it
replaces closes its idle connections.

### What every address shares

Settings for one upstream hold for each of its addresses:
`upstream_tls_verify`, `upstream_sni_from_host` (every address then
https://, and the check needs a `host` to ask for), and `host: upstream` on
a route, which sends each address its own name.

Sessions an app keeps in its own memory need the app to share them (a
database, Redis), as a visitor may reach either address. Or keep a visitor
on one address with `sticky` (see [Balancing](routes-and-backends.md#balancing)).

### Watching the addresses

tempeh logs when an address is left out, fails or passes its check, and
answers again. `tempeh_upstream_up` on `/metrics` is 1 while an address is
in use. *system* → *status* and `tempeh ctl status` list every address with
its weight, its health check and whether it is in use, and for one left out
why and until when, as the worker answering sees it.

## Leaving your proxy's sites as they are

Moving tempeh in front of a proxy that already serves many sites over TLS
usually means giving every site a second, plain listener. Instead, tempeh
can talk TLS to the proxy's existing `listen 443 ssl` blocks:

```yaml
# tempeh.yaml
upstream: "https://172.30.0.10:443"   # the proxy, no longer published
upstream_sni_from_host: true
tls:
  dir: /etc/letsencrypt/live          # the same certificates the proxy uses
```

tempeh connects to the proxy's address, asks for the request's host name in
the handshake, and checks the certificate against that name, so the proxy
picks the site as it does for a browser. A `Host` the proxy has no
certificate for fails there with a 502. Connections are kept open per site.

On the proxy, nothing changes per site. Unpublish port 443 and trust the
client address from tempeh only, at `http` level:

```nginx
set_real_ip_from 172.30.0.11;   # tempeh
real_ip_header   X-Real-IP;
```

`$scheme` stays `https`, and so do redirects, `X-Forwarded-Proto $scheme`
and `fastcgi_param HTTPS`. Plain HTTP on port 80 can stay with the proxy
(redirects, ACME challenges). A CDN in front goes into `trusted_proxies`
in tempeh, not the proxy.

---

