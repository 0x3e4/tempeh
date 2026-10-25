# tempeh

tempeh is an inline bot-management and request-filtering proxy. It sits in
front of your reverse proxy (nginx, Caddy, Traefik, …) and decides for every
request whether to **allow**, **slow down (tarpit)** or **block** it, and it
records why.

It does not just compare each request against a list of signatures. It:

- **builds a client identity** from the TLS handshake (JA4 fingerprint),
  the header set and the User-Agent, and checks that they agree. A Python
  script with a copied Chrome User-Agent still has Python's TLS handshake.
- **tracks behaviour over time**: request rate, 404s, distinct paths and a
  reputation score that decays.
- **adds up risk** from many signals into one score, instead of stopping at
  the first match. Every decision keeps a trace (`tempeh ctl why <id>`).
- **runs community detections**: [Sigma](https://sigmahq.io) rules for web
  servers are compiled and evaluated inline.
- **lets you test rules safely**: new rules can run in *shadow mode* (record
  what they would do), and `tempeh simulate` replays recorded traffic
  against changed rules before you enable them.

```
                    ┌────────────────────── tempeh ──────────────────────┐
client ──TLS/HTTP──►│ JA4 capture → identity & classification → counters │──► nginx ──► your services
                    │ → bans → policies (CEL) + Sigma → score → action   │
                    │ → response-phase rules → reputation → event log    │
                    └───────────────▲───────────────────────┬────────────┘
                     admin API :9000│                       │ events.jsonl
                         tempeh ctl ┘                       └ SIEM / simulate
```

## Quick start (Docker)

```sh
docker compose up -d --build     # tempeh on :8080 (HTTP) and :8443 (HTTPS) in front of nginx
scripts/demo.sh                  # send normal and malicious requests
docker compose exec tempeh tempeh ctl events
docker compose exec tempeh tempeh ctl why <request-id>
```

The image build downloads the SigmaHQ web rules (`--build-arg SIGMA_SYNC=false`
for an offline build). The image is about 27 MB and is based on distroless.
It runs as a non-root user with a read-only filesystem. State (events, bans,
the admin token) lives in the `/data` volume.

The demo sends every request from the same address, so reputation builds up
and the later requests get blocked even when they would pass on their own.
That escalation is intended.

## How a decision is made

1. **Identity.** tempeh resolves the client IP. `X-Forwarded-For` is only
   honoured from `trusted_proxies`, walking the header from the right. It
   parses the TLS ClientHello (JA4, ALPN, GREASE, SNI) and classifies the
   User-Agent: `browser`, `search_engine`, `ai_crawler`, `ai_assistant`,
   `seo`, `monitoring`, `scanner`, `tool` or `unknown`.
   - Search-engine claims (Googlebot, Bingbot, Applebot, YandexBot,
     Baiduspider, PetalBot) are checked with forward-confirmed reverse DNS
     (`client.bot_verified`).
   - Naming a crawler does not exempt a browser-style User-Agent from the
     consistency checks unless the claim was verified.
   - A tool or scanner token always outranks a crawler name.
2. **Behaviour.** Per-client counters cover the last minute: requests, 4xx/5xx,
   404s, distinct paths, plus a *penalty* (reputation) with a half-life.
   IPv6 clients are tracked per /64. Memory is bounded (`state.max_clients`).
3. **Bans.** These are explicit bans by IP, CIDR or JA4, with an optional
   expiry time. A banned client is blocked before any rule runs.
4. **Rules.** Every policy and Sigma rule is evaluated.
   - `allow` → trusted. It wins over everything else.
   - `block` → 403.
   - `tarpit` → the request is held for `tarpit.delay`, then forwarded (or
     blocked with `tarpit.then: block`).
   - `score` → adds points. The total plus the client's reputation is
     compared with `thresholds.tarpit` (50) and `thresholds.block` (80).
5. **Response phase.** Rules that need the upstream status (e.g. "a
   webshell URL answered 200") run after the response. They cannot stop that
   request, but they add their score to the client's reputation, so its next
   requests are judged more harshly. Each blocked request also adds
   `state.block_penalty`.
6. **Event.** The request, the client state, the decision and every matched
   rule are recorded in memory (for the API) and in `events.jsonl`.
   `Authorization`-type headers are redacted, and only cookie names are kept.

Shadow-mode rules are evaluated and recorded (`shadow_action`) but never
change what happens. To see what they would have done, run
`tempeh ctl events -action shadow`.

## Policies (CEL)

Policies live in `policies/*.yaml` and are written in
[CEL](https://cel.dev), Google's expression language (also used by
Kubernetes). Expressions are type-checked when loaded, and each one has a
cost limit per request.

```yaml
rules:
  - id: scripted-login
    title: Login attempts from scripts
    when: req.method == "POST" && req.path.startsWith("/login") && client.category == "tool"
    action: tarpit
  - id: ua-tls-mismatch
    when: client.ua_tls_mismatch
    score: 40
  - id: ai-training-crawlers
    when: client.category == "ai_crawler"
    action: block
    mode: shadow
  - id: admin-auth-failures
    phase: response
    when: resp.status in [401, 403] && req.path.startsWith("/admin")
    score: 10
```

| Variable | Fields |
|---|---|
| `req` | `id`, `ip`, `method`, `scheme`, `host`, `path` (raw), `path_normalized` (decoded, `//`, `./`, `../` resolved; use this for path checks), `path_decoded`, `query`, `query_decoded`, `uri`, `proto`, `ua`, `headers` (map, lowercase names), `header_names` |
| `client` | `ip`, `category`, `ua_family`, `bot`, `bot_verified`, `claims_browser`, `ua_tls_mismatch`, `header_hash`, `rate_1m`, `errors_1m`, `not_found_1m`, `distinct_paths_1m`, `penalty` |
| `tls` | `present`, `ja4`, `version`, `sni`, `alpn`, `grease`, `cipher_count` |
| `resp` | `status` (response phase only, otherwise 0) |

Available extensions:
- strings (`lowerAscii`, `split`, …);
- regex `matches` (RE2 syntax);
- lists and sets;
- network: `cidr("10.0.0.0/8").containsIP(req.ip)`.

## Sigma rules

tempeh loads Sigma rules with `logsource: category: webserver` (add `proxy`
in `sigma.categories` if you want those too), plus rules with
`logsource: product: tempeh`, which can use tempeh's own fields.

```sh
tempeh sigma sync                 # download the SigmaHQ web rules into rules/sigma/sigmahq
tempeh sigma lint rules/sigma     # what loads, what does not and why
tempeh ctl reload                 # activate without a restart (or send SIGHUP)
```

Of the 142 webserver/proxy rules currently in SigmaHQ, 141 compile. The
remaining one uses the server's IP address, which tempeh doesn't map yet.

**How detection rules become inline rules.** Sigma was written for alerting
on logs, so tempeh adapts it:

- The rule's **`level`** becomes a score: informational 0, low 10, medium 30,
  high 60, critical 90 (`sigma.level_scores`). A single high-level match
  tarpits; combined with other signals it blocks.
- The rule's **`status`** decides the mode: `stable` and `test` are enforced,
  `experimental` runs in shadow mode (`sigma.enforce_statuses`).
- **Per-rule overrides** work by rule id:
  ```yaml
  sigma:
    overrides:
      5513deaf-f49a-46c2-a6c8-3f111b5cb453: {action: block}
      19aa4f58-94ca-45ff-bc34-92e533c0994a: {mode: shadow}
  ```
- **The response status in conditions.** Many rules exclude failed attempts
  (`not sc-status: 404`). Inline, the status is not known yet. A negated
  status filter is therefore treated as not matching, so the attempt is
  caught before it reaches your app. A positive status condition
  (`sc-status: 200`) defers the rule to the response phase.
- **Encoding.** Every field is matched in its raw form and its
  percent-decoded forms, decoded once and twice, so `%252e%252e%252f` is
  caught by rules written for `../`.

**Field mapping** (`sigma.field_map` adds more, e.g. `"header:x-api-client"`):

| Sigma | Request |
|---|---|
| `cs-method` | method |
| `cs-uri-stem`, `c-uri-stem` | path |
| `cs-uri-query`, `cs-uri` | path + query (SigmaHQ rules often put path fragments into `cs-uri-query`) |
| `c-uri-query` | query |
| `c-uri` | full URL |
| `c-uri-extension` | file extension |
| `cs-host`, `r-dns` | Host |
| `c-useragent`, `cs-user-agent` | User-Agent |
| `cs-referer`, `cs-cookie`, `cs-content-type` | headers |
| `cs-username` | Basic auth user |
| `sc-status` | response status |
| `c-ip`, `src_ip` | client IP |
| `ja4`, `tls.sni`, `client.category`, `client.family`, `client.bot` | tempeh's own fields |
| keywords (plain lists) | the request line, User-Agent, Referer and Host |

**Supported:**
- modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`,
  `s`), `cidr`, `base64`, `base64offset`, `exists`, `cased`, `gt`/`gte`/`lt`/`lte`;
- wildcards `*` and `?`, with escaping;
- `null` values;
- conditions `and`/`or`/`not`, parentheses, `1 of`, `all of`, `N of`, `them`.

**Not supported yet:**
- correlation rules;
- the legacy `| count()` aggregation;
- Windows-specific modifiers (`windash`, `wide`);
- regex features RE2 lacks (lookarounds, backreferences).

`tempeh sigma lint` reports every rule that hits one of these.

### Adding rules at runtime

There are two ways to add rules without a restart.

**1. Upload through the API.** This works without access to the
container's filesystem:

```sh
tempeh ctl sigma test my-rule.yml     # what would it match in recent traffic? (nothing is loaded)
tempeh ctl sigma add  my-rule.yml     # validate, store, activate - in shadow mode
tempeh ctl events -rule <rule-id>     # watch what it would do
tempeh ctl rule <rule-id> -mode enforce
tempeh ctl sigma ls                   # uploaded rules, their mode and hits
tempeh ctl sigma rm <rule-id>
```

- **Validation:** an upload is compiled first. Unsupported fields or
  modifiers are rejected with the reason (HTTP 422), and an id already used
  by another rule is refused (409).
- **Storage:** uploads are stored in `sigma.custom_dir` (`/data/sigma-custom`
  in Docker), so they survive restarts. The rule needs an `id`; a UUID is
  customary.
- **Mode:** uploads start in shadow mode whatever their `status` says. Pass
  `-mode enforce`, or `-mode rule` to use the mode the rule's status implies.

**2. Drop files into a rules directory.** With `watch_rules: 10s`, tempeh
polls the policy, Sigma and config files and reloads when one changes.
`tempeh ctl reload` and `SIGHUP` reload immediately.

**Changing any rule's mode.** `tempeh ctl rule <id> -mode enforce|shadow|off`
works for every rule, CEL policies and SigmaHQ rules included, without
editing files. `-mode default` removes the override. Overrides are kept in
`state.rule_modes_file`, and `check` and `simulate` read the same file.

## Kernel blocking

```sh
docker compose --profile kernel up -d --build   # Linux host: adds the enforcer container
docker compose exec tempeh tempeh ctl blocklist # what is being dropped in the kernel
sudo nft list table inet tempeh                 # the rules, with drop counters
```

Without an enforcer, a blocked client still costs a TCP handshake, a TLS
handshake and an HTTP parse on every attempt. With **`tempeh enforce`**
running, repeat offenders are dropped by the Linux kernel (nftables) before
any of that.

- **What goes to the kernel:**
  - IP and CIDR bans (JA4 bans can't be enforced at packet level);
  - clients whose reputation reaches `kernel.escalate_penalty` (default 300).
    They stay blocked for `kernel.escalate_ttl` (10 min). Each blocked request
    adds 25, so a client gets there after about a dozen blocked attempts in a
    short time.
- **Private ranges are never escalated by default**
  (`kernel.never_escalate`: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).
  That is where load balancers live, and one missing from `trusted_proxies`
  would otherwise get dropped, taking every client behind it along. tempeh
  also logs a warning (once per peer) and counts
  `tempeh_untrusted_forwarded_total` when an untrusted peer sends
  `X-Forwarded-For`, which is the typical sign of that misconfiguration.
- **Only direct peers are escalated.** Their address is proven by the TCP
  handshake, so this can't be used to block someone else's address with
  spoofed packets. Addresses learned from `X-Forwarded-For` are never
  escalated: behind a CDN or load balancer the packets come from the proxy,
  and a kernel block would hit everyone.
- **Privileges stay separate.** tempeh stays unprivileged. The enforcer is
  the same binary in its own container:
  - it has only `CAP_NET_ADMIN` and host networking;
  - it reads the blocklist with the read-only token;
  - it long-polls `GET /v1/blocklist`, so a new block is in the kernel
    within milliseconds.
- **Fail-safe:**
  - Every kernel entry has a timeout; permanent bans are refreshed every
    minute, with an `-max-ttl` of 1 h. If tempeh or the enforcer stops,
    blocks expire on their own instead of locking people out forever.
  - The enforcer removes its table on shutdown (`-keep` to retain it).
- **Scoped:**
  - Only the given TCP ports are dropped (`-ports 8080,8443`), so SSH and
    other services keep working.
  - Loopback and link-local can never be blocked. `-never` protects more
    ranges, such as your office or monitoring.
  - Ranges broader than /16 (IPv4) or /32 (IPv6) are refused.
- **How it works:** one table `inet tempeh` holds two interval sets with
  per-element timeouts and a `prerouting` chain at priority `raw` (-300).
  That is ahead of connection tracking and Docker's port mapping, so it also
  works for published container ports. Updates are atomic `nft -f`
  transactions.
- **Unblocking:** `tempeh ctl unblock <ip>` removes an escalated client and
  resets its reputation. Bans are removed with `tempeh ctl unban <id>`.

Without Docker, run `sudo tempeh enforce -ports 80,443 -token-file /path/read.token`.
`-dry-run` prints the nftables script instead of applying it.

## Alerts (Apprise)

tempeh sends alerts through [Apprise](https://github.com/caronc/apprise-api),
so any of its ~100 services works: Discord, Slack, Telegram, ntfy, Matrix,
Gotify, Pushover, email and more. tempeh only talks to apprise-api over HTTP.
The destinations and their credentials are configured there, never in tempeh.

```sh
# .env next to compose.yml
TEMPEH_APPRISE_URL=http://apprise:8000
APPRISE_URLS=discord://webhook_id/webhook_token ntfy://ntfy.sh/my-topic

docker compose --profile notify up -d --build
```

| Event | When |
|---|---|
| `escalation` | a client was added to the kernel blocklist (with its last request, client type, JA4) |
| `attack` | blocked requests per minute exceeded `notify.attack_blocks_per_min` (with top clients, rules and paths), and again when it ended (after 5 quiet minutes) |
| `reload_error` | a config or rule reload failed; the previous rules stay active |
| `ban` | a ban was added through the API or `tempeh ctl ban` (off by default) |

What a message looks like:

```
tempeh: 1× escalation, 1× ban
• kernel block 10.98.0.2/32
  reputation 75 (threshold 60), blocked for 10m0s
  last request: GET /.​env
  client: unknown, other
  details: tempeh ctl why 6c1f0a9e2b7d4410
  decision: block (sensitive-files)
• ban cidr 198.51.100.0/24
  for 1h0m0s, reason: abuse report #42
```

- **Batching.** Events within `notify.batch` (30 s) are sent as one message,
  so a large attack produces a few alerts, not thousands.
- **Safe with attacker-controlled text.** Alerts contain only what tempeh
  derived itself: client category and family, rule ids, reputation and the
  request id (`tempeh ctl why <id>` shows the rest). The only exception is
  the request path, reduced to ordinary path characters. User-Agents and
  query strings are never included; they may be chosen to phish you or may
  carry secrets. Link markup, auto-linkable URLs and domains, and `@`
  mentions are defused, because chat services render even plain text.
- **Delivery.** It never blocks request handling. A failed delivery is
  retried once on network errors and 5xx. It is not retried on 424 (partial
  delivery), so you don't get duplicates. Counts appear in
  `tempeh_notifications_{sent,failed,dropped}_total`.
- **Saved configurations.** With a saved apprise-api configuration, set
  `notify.key` (and optionally `notify.tag`) instead of stateless URLs.

## Reporting and Grafana

![tempeh overview dashboard](docs/grafana-dashboard.png)

```sh
docker compose --profile monitoring up -d --build   # + Prometheus and Grafana on http://localhost:3000 (admin/admin)
```

The **tempeh overview** dashboard is provisioned automatically. It shows
requests by decision and by client category, blocked share, shadow-mode
blocks, the top rules, top blocked clients and paths, top JA4 fingerprints,
rule evaluation latency, response classes and errors. The screenshot comes
from the demo, where every request arrives from one address; that is why
nearly everything ends up blocked.

**Prometheus (`GET /metrics`; no token unless `admin.metrics_auth: true`).**

| Metric | Labels / meaning |
|---|---|
| `tempeh_requests_total` | `action` (allow, tarpit, block), `category` (browser, ai_crawler, scanner, …) |
| `tempeh_rule_hits_total` | `rule`, `title`, `source`, `mode` |
| `tempeh_shadow_blocks_total`, `tempeh_ban_hits_total`, `tempeh_concurrency_limited_total` | counters |
| `tempeh_responses_total` | `class` (2xx … 5xx) |
| `tempeh_evaluation_seconds` | histogram of rule evaluation time per request |
| `tempeh_upstream_errors_total`, `tempeh_engine_errors_total`, `tempeh_events_dropped_total` | counters |
| `tempeh_tracked_clients`, `tempeh_bans_active`, `tempeh_tarpit_in_flight`, `tempeh_kernel_blocklist_entries`, `tempeh_rules_loaded{source,mode}` | gauges |
| `tempeh_top_requests` | `dimension` (clients, blocked_clients, rules, paths, blocked_paths, ja4), `key`: top N over the last 15 min |

`tempeh_top_requests` exists because "which clients, paths and fingerprints"
would be unbounded as normal Prometheus labels. tempeh keeps approximate
top-N tables in fixed memory (the Space-Saving algorithm) and exports only
the current top `stats.prometheus_top` entries. Set it to 0 if client
addresses must not end up in your metrics store. Set `admin.metrics_auth: true`
if anything other than Prometheus can reach the admin port. Prometheus then
scrapes with `authorization: {credentials_file: …}` containing the read token.

**JSON (`GET /v1/stats?window=1h&step=5m&top=10`).**
- **What it returns:** per-minute aggregates for the last
  `stats.retention` (24 h): totals, a time series by action, categories,
  status classes and every top-N table.
- **Grafana:** use it with the
  [Infinity](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/)
  plugin. `window` accepts Grafana's `${__range_s}`.
- **Other uses:** cron reports, or `tempeh ctl stats -window 6h`.

**Tokens.** Dashboards should use the read-only token
(`admin.read_token_file`, or `TEMPEH_READ_TOKEN`). It is accepted on every
`GET` endpoint but cannot ban, upload or change rules.

**Logs.** `events.jsonl` has one JSON object per request with the full
decision trace. You can ship it to Loki, Elasticsearch or a SIEM with the
usual collectors (Promtail, Vector, Filebeat).

### Admin API reference

| Endpoint | Token | Purpose |
|---|---|---|
| `GET /healthz` | none | health |
| `GET /metrics` | none, or read with `admin.metrics_auth` | Prometheus |
| `GET /v1/status` | read | counters, loaded rules |
| `GET /v1/stats` | read | aggregates and top-N tables |
| `GET /v1/rules?source=` | read | rules with hit counters |
| `PATCH /v1/rules/{id}` `{"mode":"enforce"}` | admin | change a rule's mode (persisted) |
| `POST /v1/reload` | admin | reload rules from disk |
| `GET /v1/sigma` | read | uploaded rules |
| `POST /v1/sigma?mode=shadow` (YAML body) | admin | upload a rule |
| `POST /v1/sigma/test` (YAML body) | admin | dry-run a rule against recent traffic |
| `DELETE /v1/sigma/{id}` | admin | delete an uploaded rule |
| `GET /v1/events?action=&ip=&rule=&limit=` | read | recent decisions |
| `GET /v1/events/{id}` | read | one decision with its trace |
| `GET /v1/clients/{ip}` | read | a client's behaviour counters |
| `GET/POST /v1/bans`, `DELETE /v1/bans/{id}` | read / admin | bans |
| `GET /v1/blocklist?since=&wait=30s` | read | kernel blocklist (long poll), used by `tempeh enforce` |
| `DELETE /v1/blocklist?prefix=` | admin | unblock an escalated client and reset its reputation |

## CLI

```
tempeh run       -config tempeh.yaml          start proxy + admin API
tempeh check     -config tempeh.yaml          validate config, policies, Sigma
tempeh simulate  -events data/events.jsonl [-policies new.yaml] [-sigma dir]
tempeh sigma     sync | lint <paths>
tempeh enforce   -ports 80,443 [-url] [-token-file] [-never cidr,...] [-dry-run]   kernel blocking (CAP_NET_ADMIN)
tempeh ctl       status | stats [-window 1h] | rules [-hits] | rule <id> -mode enforce|shadow|off|default
                 reload | sigma ls|test|add|rm | events [-action block|tarpit|shadow] [-ip] [-rule]
                 why <request-id> | client <ip> | bans | ban <ip|cidr|ja4> [-ttl 1h] [-reason] | unban <id>
                 blocklist | unblock <ip|prefix>
```

The `ctl` commands talk to the admin API. They use `TEMPEH_ADMIN_URL`
(default `http://127.0.0.1:9000`) and `TEMPEH_ADMIN_TOKEN`; inside the
container the token file `/data/admin.token` is used automatically. Add
`-json` to get raw output.

Example `simulate` output after making a rule stricter:

```
ACTION  RECORDED  SIMULATED
allow   5         4
tarpit  3         2
block   4         6

2 decisions would change
  allow → block      1
  tarpit → block     1
```

## Running it for real

- **TLS.** Point `tls.cert`/`tls.key` at real certificates. tempeh must
  terminate TLS itself to compute JA4. If something else terminates TLS
  (a CDN or load balancer), set `trusted_proxies` and, if that component can
  compute JA4 (e.g. the nginx/HAProxy JA4 modules), set `ja4_header`.
- **Never expose the admin API.** Bind it to localhost or an internal
  network. It is authenticated with a token, but it can ban and unban.
- **Start in shadow mode** for anything you're not sure about, then compare
  `tempeh ctl events -action shadow` and `tempeh simulate` against real
  traffic.
- **Shared addresses.** Behaviour and reputation are tracked per IP (per /64
  for IPv6). Many users behind one NAT share a reputation, so keep
  `block_penalty` moderate if that applies to you. Someone holding a large
  IPv6 allocation (a /48) can still rotate through many /64s; per-fingerprint
  counters are on the roadmap.
- **Fail-open.** With `fail_open: true` (the default), an internal error lets
  the request through rather than taking your site down.
- **Slow clients.** Request bodies up to `limits.buffer_body` (64 KiB) are
  received completely before anything goes upstream. Every request must
  arrive within `limits.read_timeout` (60 s), and one client can have at most
  `limits.max_inflight_per_client` (256) requests in flight; beyond that it
  gets 429. Raise the timeout if you accept large uploads over slow links.
  Raise the cap if many users share one address and you can't set
  `trusted_proxies`.
- **What gets stored.** Events redact credentials in headers, cookie values,
  and query parameters whose names look secret (`events.redact_query_params`).
  Secrets inside the path itself (`/reset/<token>`) are stored as they are.

All options are documented in [`deploy/tempeh.yaml`](deploy/tempeh.yaml).

## Development

```sh
go test -race ./...                           # unit and integration tests
go run ./cmd/tempeh run -config deploy/tempeh.local.yaml
make sigma-sync && make bench                 # evaluation cost with all rules
```

If you're coming from Python or JavaScript:

- **Building:** `go build` produces one static binary, with no runtime or
  virtualenv to ship.
- **Dependencies:** they are pinned in `go.mod` and `go.sum` (like a lockfile).
- **Code layout:** each directory is a package. `internal/` packages can only
  be imported from inside this module.
- **Concurrency:** every request runs on its own goroutine (a cheap thread).
  Shared state uses mutexes or atomics. `go test -race` detects data races.
- **Errors:** errors are returned values (`if err != nil`), not exceptions.
- **Where to start reading:** the request path is
  `internal/edge/server.go` (`ServeHTTP`) → `internal/engine/engine.go`
  (`Evaluate`). Rules plug in through the two-method `engine.Rule`
  interface.

Package overview:

| Package | Role |
|---|---|
| `cmd/tempeh` | CLI entry point |
| `internal/edge` | listeners, TLS + ClientHello capture, proxying, tarpit |
| `internal/fingerprint` | ClientHello parser and JA4 (verified against Wireshark) |
| `internal/classify` | User-Agent categories, UA/TLS consistency, header hash |
| `internal/engine` | request model, scoring, decision traces |
| `internal/policy` | CEL policies |
| `internal/sigma` | Sigma compiler (conditions, modifiers, field mapping) |
| `internal/state` | per-client counters (bounded), bans |
| `internal/events` | ring buffer and JSONL event log |
| `internal/stats` | per-minute aggregates and top-N tables for reporting |
| `internal/verify` | reverse-DNS verification of crawler claims |
| `internal/kernel` | nftables enforcer (`tempeh enforce`) |
| `internal/notify` | alerts through Apprise (batching, attack detection) |
| `internal/api` | admin API |

**Performance.** With the default policies plus all 88 SigmaHQ webserver
rules, evaluation takes about 100 µs per request on one core. The next step
is a multi-pattern prefilter (Aho–Corasick) shared by all Sigma rules.

## Roadmap

- **Challenges:** proof-of-work and Privacy Pass, with signed clearance
  cookies tied to the fingerprint.
- **Verified bots:** published IP ranges (for crawlers without reverse DNS)
  and Web Bot Auth (HTTP message signatures) for AI agents.
- **Per-fingerprint counters:** rate and reputation per JA4 / header hash, not
  only per address.
- **Better fingerprints:** HTTP/2 fingerprints (SETTINGS, priorities) and
  header-order fingerprints (needs raw header capture).
- **Detection:** Sigma correlation rules on the per-client counters, and an
  asynchronous analyzer that clusters fingerprints into campaigns and pushes
  expiring decisions back to the edge.
- **Scale:** shared state for multi-node deployments.
- **Kernel blocking:** an XDP backend for very large floods.

## Licenses

- **JA4:** the TLS client fingerprint is from
  [FoxIO](https://github.com/FoxIO-LLC/ja4) (BSD 3-Clause). The other JA4+
  fingerprints (JA4H, JA4S, …) are under the FoxIO License, which restricts
  commercial use, and are not implemented here.
- **SigmaHQ rules:** these are under the Detection Rule License (DRL) 1.1.
  `tempeh sigma sync` keeps the license file next to the downloaded rules.
