# Several workers, updates without downtime

A single tempeh container is gone for a few seconds whenever it restarts,
for example for an image update. With two or more workers behind a load
balancer, you update them one at a time, and the balancer moves the clients
of the worker that restarts to the others.

`compose.yml.example` (and what `setup.sh` writes for a cluster) runs that
layout: `lb` spreads connections over `tempeh-a` and `tempeh-b`, which share
the `/data` volume. `scripts/rollout.sh` updates every service named
`tempeh` or `tempeh-*`:

```sh
scripts/rollout.sh             # pull the image; recreate tempeh-a if it changed, wait until healthy, then tempeh-b
scripts/rollout.sh --restart   # after editing tempeh.yaml: restart them in place, no pull, one at a time
scripts/rollout.sh --recreate  # after editing compose.yml or .env: recreate them, one at a time
scripts/rollout.sh --build     # in this checkout: build the image from source first
```

A worker whose image didn't change is left alone, so a rollout without a new
image takes seconds. `--restart` keeps the containers and only restarts the
process, which is all a change to `tempeh.yaml` or the policies needs. To
update only some workers, name them: `scripts/rollout.sh tempeh-a tempeh-c`.

If a worker doesn't become healthy within `ROLLOUT_TIMEOUT` seconds (180),
the script stops there and the others keep serving the old version.

Each worker needs a name of its own, in `cluster.node` or `TEMPEH_NODE`: up
to 32 lowercase letters, digits, `-` and `_`, starting with a letter. Without
one, tempeh runs as a single worker.

## How a rollout stays seamless

Three things keep a client from noticing a worker restart.

**The worker drains.** On SIGTERM it goes on answering for `listen.drain`
(5 s; `0` closes at once), closes every connection after its answer and says
`draining` on `/healthz`. Clients reconnect, and once its listeners close the
balancer sends them to the other worker. Requests still running then get
15 s to finish. `stop_grace_period: 30s` in `compose.yml` covers both.

**The script lets the balancer catch up.** After a worker is healthy again,
the script waits `ROLLOUT_SETTLE` seconds (10) before it stops the next one.
A recreated worker has a new address, which the balancer has to learn:
HAProxy within a second or two, nginx within 5 s (and nginx avoids a worker
that failed for 5 s more). Without the wait, both workers could look gone to
it for a moment.

**The balancer sees it coming.** HAProxy checks every worker's `/healthz`
each second and takes a draining one out before it closes its listeners. It
gives up on a worker that is gone after 500 ms (`timeout connect`) and tries
the next.

A request in the moment a connection closes can still fail; browsers repeat
a GET on a fresh connection by themselves.

## What the workers share

Shared through files in `/data`, changed under a lock:

| Shared | How |
| --- | --- |
| **Bans** | `ctl ban` on any worker applies on all of them within `cluster.sync` (1 s). Hits add up. |
| **Rule modes and exceptions, uploaded and synced Sigma rules** | `ctl rule`, `ctl except`, `ctl sigma add/rm` and `ctl sigma sync` on any worker; the others reload. One worker downloads the SigmaHQ rules for all. |
| **Subscribed rules** | one worker looks at the [sources](subscribing-to-rules.md#subscribing-to-rules) for all, and a change taken or kept on any worker holds on each. |
| **Shared rules** | one worker publishes them for [your other tempehs](subscribing-to-rules.md#sharing-rules-between-your-own-tempehs), and every worker hands them out. |
| **Decisions and stats** | each worker writes its own event log (`events.<node>.jsonl`) and reads the others'. |
| **Tokens** | the first worker creates them; the others use them. |

Policy and Sigma files are mounted into every worker anyway. Because each
worker reads the others' event logs, the dashboard, `ctl events`, `ctl why`
and `/v1/stats` show every decision on every worker, with the worker that
made it. After a restart they come back from all the logs.

Kept per worker:

- **Reputation and the per-minute counters** of each client (`ctl client`).
  That is why the balancer has to keep a client on the same worker. While a
  worker restarts, its clients start from zero on another one, and again
  when they move back.
- **Counters on `/metrics` and in `ctl status`.** Scrape every worker and
  `sum()` them. The `tempeh_top_requests` gauges come from the shared stats,
  so every worker exports the same values: take `max()`.
- **Escalated clients** in the kernel blocklist. `tempeh enforce -url` takes
  the admin URLs of all workers and blocks what any of them blocks.
  `ctl blocklist` and `ctl unblock` act on one worker, the one that
  escalated the client (`ctl why` names it).
- **Alerts.** Each worker sends its own; the attack threshold counts its own
  blocks.
- **`events.sample_allowed`.** Below 1, the other workers only see the
  sampled share of a worker's clean requests.

**The load balancer** has to:

1. keep a client on one worker: a consistent hash on the client address;
2. try the next worker when one refuses a connection (a worker that stops
   closes its listeners first and finishes the requests it has);
3. pass on the client address: the PROXY protocol from a TCP balancer, or
   `X-Forwarded-For` from an HTTP one.

> [!NOTE]
> The workers have to run on one host and share one volume: the locks are
> `flock(2)` locks. For workers on several hosts, or to share the per-worker
> state above too, see [Several hosts (Redis)](several-hosts-redis.md#several-hosts-redis).

## The load balancer in front

[`deploy/lb/`](../deploy/lb) has one for each choice `setup.sh` offers:

| | TLS ends at | Keeps a client on one worker | Notices a worker stopping | |
| --- | --- | --- | --- | --- |
| [HAProxy](../deploy/lb/haproxy.cfg) (default) | tempeh | yes (source hash) | before it stops: checks `/healthz` every second | recommended |
| [nginx](../deploy/lb/nginx.conf) | tempeh | yes | when it refuses a connection | no health checks in the free version |
| [Traefik](../deploy/lb/traefik.yml) | tempeh | no (round robin) | when it refuses a connection | the workers then need Redis, which shares each client's numbers |
| [Caddy](../deploy/lb/Caddyfile) | Caddy, with automatic certificates | yes (client IP hash) | before it stops: checks `/healthz` | tempeh loses the TLS and TCP signals |

**What you keep, and what Caddy costs.** HAProxy, nginx and Traefik pass
connections through untouched, with a PROXY protocol header in front.
tempeh still terminates TLS, so JA4 keeps working. Kernel blocking keeps
working too, because the balancer runs on the same host and the packets
still come from the client's address.

Caddy terminates TLS and sends `X-Forwarded-For`: certificates without any
work, at the price of JA4, the HTTP/2 and TCP fingerprints and the round
trip signals.

With another HTTPS port than 443, Caddy has to know what visitors use: it
sends them there from http and names the port for HTTP/3. `setup.sh` asks.
If they type the port, it is in the site's address
(`shop.example.com:8443`); if a router forwards 443 to it, it is not.

**Hardened as shipped.** None of them names itself or its version:

- HAProxy, nginx and Traefik answer no HTTP of their own on these ports, and
  Caddy has `header -Server` and `header -Via`.
- No stats page, API or dashboard is enabled. Traefik neither checks for
  updates nor sends usage data.
- HAProxy runs unprivileged with a cap on connections.

tempeh itself takes `Server`, `X-Powered-By` and similar headers out of
every upstream response (`hide_response_headers`), so the software behind it
stays unnamed too. `pages.errors` replaces the upstream's error pages for
browsers as well.

**The workers** are set up through the environment:

| Variable | Value |
| --- | --- |
| `TEMPEH_NODE` | `a`, `b`: the worker's name (`cluster.node`) |
| `TEMPEH_PROXY_PROTOCOL` | `true` (`listen.proxy_protocol`) |
| `TEMPEH_TRUSTED_PROXIES` | the balancer's address, and only that (`trusted_proxies`) |

With `listen.proxy_protocol`, peers in `trusted_proxies` must start every
connection with the header (v1 or v2). Everyone else connects as usual,
and so do the ranges of a proxy given by name (`cloudflare`): only an
address you list may send the header.
tor's header for an onion service goes to a listener of its own,
`listen.onion` (see [Onion services](onion-services-tor.md#onion-services-tor)).

## Behind your reverse proxy, with two workers

`setup.sh` writes this for you when TLS ends at your proxy (choose "Somewhere
else already"); here is what it amounts to.

For the [layout above](behind-your-reverse-proxy.md#behind-your-reverse-proxy), run two tempeh
containers with fixed addresses and let nginx balance between them. The same
`tempeh.yaml` serves both; only the name differs.

```yaml
# compose.yml
x-tempeh: &tempeh
  image: tempeh:dev
  restart: unless-stopped
  stop_grace_period: 30s          # finish the requests in flight
  volumes:
    - ./tempeh.yaml:/etc/tempeh/tempeh.yaml:ro
    - tempeh-data:/data           # shared by both
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  healthcheck:
    test: ["CMD", "tempeh", "health"]
    interval: 15s
    timeout: 3s
    start_period: 2m
    start_interval: 1s            # Docker 25+

services:
  tempeh-a:
    <<: *tempeh
    environment: {TEMPEH_NODE: a}
    networks: {proxy: {ipv4_address: 172.30.0.11}}
  tempeh-b:
    <<: *tempeh
    environment: {TEMPEH_NODE: b}
    networks: {proxy: {ipv4_address: 172.30.0.12}}

networks:
  proxy:
    name: proxy
    external: true

volumes:
  tempeh-data:
```

At `http` level in nginx, next to the `map`:

```nginx
upstream tempeh {
    hash $remote_addr consistent;                         # a client stays on one worker
    server 172.30.0.11:8080 max_fails=1 fail_timeout=5s;
    server 172.30.0.12:8080 max_fails=1 fail_timeout=5s;
}
```

In `snippets/tempeh.conf`, replace the `proxy_pass` line:

```nginx
proxy_pass http://tempeh;
proxy_connect_timeout 2s;   # a worker that is restarting: on to the next one
```

And trust both workers in every internal block:

```nginx
set_real_ip_from 172.30.0.11;
set_real_ip_from 172.30.0.12;
real_ip_header   X-Real-IP;
```

`proxy_next_upstream` retries on the other worker when a connection is
refused, also for `POST`, because nothing was sent yet. Copy
[`scripts/rollout.sh`](../scripts/rollout.sh) next to your `compose.yml` for
updates.

**Coming from one worker:** stop the old `tempeh` service and start the two
new ones on the same volume. Bans, rule modes and tokens carry over. The old
`events.jsonl` is read by both workers, so its decisions stay in the
dashboard, listed as an unnamed worker for a day.

---

