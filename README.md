<p align="center"><img width="120" src="./docs/logo.svg" alt="Tempeh logo" /></p>

# Tempeh

> A self-hosted security gateway that knows who it is talking to. tempeh sits in front of your reverse proxy, recognises clients by their TLS fingerprint, behaviour and reputation, scores every request with CEL policies and Sigma rules, and drops repeat offenders in the Linux kernel.

For every request tempeh decides whether to **allow**, **challenge**, **slow down (tarpit)** or **block** it, and it records why. One static Go binary sits between the internet and nginx, Caddy or Traefik. Nothing leaves your host.

[![Sponsor](https://img.shields.io/badge/sponsor-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/0x3e4)
![Version](https://img.shields.io/badge/version-0.17.0-informational)
![License](https://img.shields.io/badge/license-MIT-green)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![CEL](https://img.shields.io/badge/policies-CEL-4285F4?logo=google&logoColor=white)
![Sigma](https://img.shields.io/badge/detections-Sigma-4B32C3)
![JA4](https://img.shields.io/badge/fingerprint-JA4-2E7D32)
![nftables](https://img.shields.io/badge/kernel-nftables-FCC624?logo=linux&logoColor=black)
![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?logo=prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?logo=grafana&logoColor=white)
![Apprise](https://img.shields.io/badge/alerts-Apprise-6E40C9)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

---

<p align="center">
  <img src="./docs/dashboard.png" alt="Tempeh's built-in dashboard: the overview with figures for the window, the traffic chart and a world map of where the requests come from" width="100%" />
</p>

---

## Table of contents

- [Tempeh's vision](#tempehs-vision)
- [Highlights](#highlights)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Behind your reverse proxy](#behind-your-reverse-proxy)
- [Routes and backends](#routes-and-backends)
- [Auth requests (nginx, Traefik, Caddy)](#auth-requests-nginx-traefik-caddy)
- [Several workers, updates without downtime](#several-workers-updates-without-downtime)
- [Several hosts (Redis)](#several-hosts-redis)
- [Onion services (Tor)](#onion-services-tor)
- [How a decision is made](#how-a-decision-is-made)
- [Policies (CEL)](#policies-cel)
- [Sigma rules](#sigma-rules)
- [Request bodies](#request-bodies)
- [AI bots and agents](#ai-bots-and-agents)
- [Bot management](#bot-management)
- [MCP servers](#mcp-servers)
- [APIs (OpenAPI)](#apis-openapi)
- [Challenges](#challenges)
- [Pages](#pages)
- [Sharing a decision](#sharing-a-decision)
- [Client signals](#client-signals)
- [Swarms](#swarms)
- [Logins](#logins)
- [Costs](#costs)
- [Countries (GeoIP)](#countries-geoip)
- [Kernel blocking](#kernel-blocking)
- [Alerts (Apprise)](#alerts-apprise)
- [Log shipping (syslog, GELF, Loki)](#log-shipping-syslog-gelf-loki)
- [Privacy](#privacy)
- [Built-in dashboard](#built-in-dashboard)
- [Changing things from the dashboard](#changing-things-from-the-dashboard)
- [Signing in and roles](#signing-in-and-roles)
- [MCP access to tempeh](#mcp-access-to-tempeh)
- [Reporting and Grafana](#reporting-and-grafana)
- [CLI](#cli)
- [Configuration](#configuration)
- [Running it for real](#running-it-for-real)
- [Project layout](#project-layout)
- [Development](#development)
- [Tech stack](#tech-stack)
- [Releases and security](#releases-and-security)
- [Licenses](#licenses)
- [Support](#support)

---

## Tempeh's vision

Classic WAFs are signature lists. A request comes in, is compared against
patterns, and the first match wins. That worked when an attack was one bad
request. The traffic that hurts today looks harmless one request at a time:
credential stuffing over residential proxies, scrapers that rotate
User-Agents, AI crawlers that ignore `robots.txt`, and scanners that sweep
for a new CVE within hours of its publication. None of them have to send
anything a signature would catch.

tempeh starts from a different question. It doesn't only ask "does this
request look bad?" but also **"who is sending it, how are they behaving, and
does their story add up?"** Its design follows from that:

1. **Identity before content.** The TLS handshake (JA4), the set of headers
   and the User-Agent each say what software is talking, and tempeh checks
   that they agree. A Python script with a copied Chrome User-Agent still has
   Python's TLS stack. Claims are verified, not trusted: "I am Googlebot"
   only counts after forward-confirmed reverse DNS.
2. **Behaviour over single requests.** Every client has counters for the
   last minute (rate, errors, 404s, distinct paths) and a reputation that
   decays over time. A client is judged by what it has been doing, not just
   by its latest request.
3. **Evidence adds up.** Weak signals that mean little alone (no
   `Accept-Language`, a scripted TLS stack, a burst of 404s) are scored and
   added up. Thresholds decide, not a single brittle tripwire, so one noisy
   rule can't take your site down.
4. **Every decision explains itself.** `tempeh ctl why <id>` shows the
   client, every rule that matched and the points each one added. A block
   you can't explain is a block you can't defend or fix.
5. **Change without fear.** New rules can run in shadow mode, which records
   what they would have done. `tempeh simulate` replays recorded traffic
   against changed rules. `tempeh ctl sigma test` shows what an uploaded
   rule would have matched before it is loaded.
6. **Shared detections, local control.** The community writes
   [Sigma](https://sigmahq.io) rules and tempeh runs them inline. Your own
   logic is written in [CEL](https://cel.dev). Both reload at runtime, from
   disk or through the API, without a restart.
7. **Stop it where it's cheapest.** A repeat offender is dropped by the
   kernel before the TCP handshake. Everything else is judged at the edge,
   before your upstream spends a cycle. What only the response reveals (a
   webshell URL that answered `200`) feeds back into the client's reputation.
8. **Safe by default, small by design.** tempeh fails open, every kernel
   block expires on its own, and private ranges are never escalated.
   Alerts leave out User-Agents and query strings and defuse links, so they
   can't be turned into phishing. It is a single static binary
   in a distroless image (about 15 MB to pull), with no cloud service and
   no telemetry.

### What tempeh is not

- **Not a DDoS scrubber.** Kernel drops make floods cheap to reject, but
  traffic that saturates your uplink has to be stopped upstream.
- **Not a substitute for patching.** Sigma rules catch known exploitation
  patterns. They buy time; they don't fix the vulnerable service.
- **Not a payload-matching WAF for bodies.** tempeh checks the shape of
  form, multipart, JSON and XML bodies (size, field names, nesting, part
  headers, DTDs) as they stream, and rules see the field names. It does not
  search body values for attack strings; SQL injection inside a JSON value
  is the application's to handle.

### Where it's going

Everything under [Highlights](#highlights) works today. What comes next:

| | |
| --- | --- |
| **Next: identity beyond the address** | Telling browser engines apart by their HTTP/1.1 header order once real captures of it agree. |
| **Later: campaigns, not clients** | An asynchronous analyzer that clusters fingerprints into campaigns and pushes expiring decisions back to the edge. |
| **Later: scale** | An XDP backend for very large floods. |

---

## Highlights

### Who is asking

| | |
| --- | --- |
| **Client identity** | JA4 from the raw ClientHello (verified against Wireshark, also over QUIC), the HTTP/2 fingerprint, HTTP/1.1 header order and case, the header set, the TCP SYN, and the User-Agent in 9 categories. A User-Agent its stacks contradict is caught, and the TCP and TLS round trips give away proxies that relay TCP. [More](#client-signals) |
| **Verified bots and AI agents** | Claims checked against the address lists OpenAI, Anthropic, Perplexity, Google, Bing and others publish, reverse DNS and Web Bot Auth signatures. Training, search, user fetches and agents are told apart, borrowed names challenged, robots.txt enforced. [More](#ai-bots-and-agents) |
| **Behaviour & reputation** | Counters for the last minute and a decaying reputation per IPv4 address or IPv6 /64, per swarm, per IPv6 /48 and per /24 of a cloud, in bounded memory, so rotating addresses doesn't start clean. A visitor cookie without an id tells people who come back from scrapers. [More](#swarms) |
| **Networks and lists** | `client.asn`, `client.hosting`, address lists from Spamhaus, abuse.ch, FireHOL and others by preset, and what GreyNoise, AbuseIPDB, ipapi.is or Shodan say of suspicious addresses, looked up in the background. For those who want it, attacks it blocked go to AbuseIPDB. [More](#address-lists) |
| **Onion services** | Every tor circuit is a client of its own: one visitor's ban, reputation or solved challenge takes nobody else along. [More](#onion-services-tor) |

### What tempeh checks

| | |
| --- | --- |
| **Risk scoring** | Every matching rule adds points: tarpit at 50, block at 80. `allow`, `block`, `tarpit`, `challenge` and `labyrinth` rules can still decide outright. [More](#how-a-decision-is-made) |
| **CEL policies** | Type-checked when loaded, cost-limited per request, with regex (RE2), lists, sets and CIDR functions. 43 default policies included. [More](#policies-cel) |
| **Sigma rules** | 141 of the 142 SigmaHQ webserver/proxy rules compile, `sigma.sync` keeps them current, and one Aho–Corasick pass skips what can't match. Correlation rules, uploads, tests against recent traffic, reloads without a restart. [More](#sigma-rules) |
| **Rate limits** | Any rule can count, `rate: {limit: 10, window: 1m}`, per client or per whatever a CEL expression says. [More](#counting-with-rate) |
| **Request bodies** | Form, multipart, JSON and XML checked as they stream (chunked and gzip too): field count, nesting, part headers, denied names, DTDs. A violation cuts the body off. [More](#request-bodies) |
| **Logins** | Credential stuffing seen across accounts, clients and swarms before the upstream hashes a password, with presets for Keycloak, Authentik and AD FS. Accounts are pseudonyms; nobody is locked out for good. [More](#logins) |
| **MCP servers** | OAuth-aware 401s, Origin against DNS rebinding, JSON-RPC validation, allowed methods and tools, and a rate per session. [More](#mcp-servers) |
| **APIs** | Requests checked against the API's OpenAPI document, which tempeh finds itself. Endpoints are learned from the traffic, and an API without a document gets a draft. [More](#apis-openapi) |
| **Safe rollout** | Shadow mode, per-rule modes (`enforce`, `shadow`, `off`), `simulate` replays and `sigma test` dry runs. |

### How tempeh answers

| | |
| --- | --- |
| **Challenges** | A proof of work that grows with the risk, browser checks against automation, a wait for browsers without JavaScript, and Privacy Pass on Safari. The cookie is bound to network, JA4 and User-Agent. Pages in your site's look, in 11 languages, and error pages for your services' 404s and 5xx. [More](#challenges) |
| **Labyrinth** | A crawler that takes what it was refused can be sent into generated pages instead. [More](#labyrinth) |
| **Bans and kernel blocking** | Bans for repeat offenders that double. A separate `tempeh enforce` container (only `CAP_NET_ADMIN`) drops them with nftables before the TCP handshake: port-scoped, expiring, updated incrementally. [More](#kernel-blocking) |
| **Edge protection** | HTTP/3 as the first hop, with Retry under load and no replayable 0-RTT; read timeouts, small bodies buffered, a concurrency cap per client, a tarpit, and responses withheld that would leak memory through a session cookie. |
| **Bypass and under attack** | One click, or `tempeh ctl`, for a host or all of them: stop enforcing, or challenge everyone. Both end by themselves. |
| **Sharing a decision** | A link that shows one decision to someone without the dashboard, such as the visitor it refused, with the address masked. It opens once or as often as chosen, and a chat app's preview doesn't use it up. [More](#sharing-a-decision) |

### Running it

| | |
| --- | --- |
| **Routes** | A host's requests go to named backends by path, method, header or country, with health checks and failover, least-connections, slow start and sticky visitors, prefixes taken off, timeouts per route, and addresses drained from the dashboard. Edited on the dashboard too, checked before they are saved. [More](#routes-and-backends) |
| **Auth requests** | nginx `auth_request`, Traefik `forwardAuth` and Caddy `forward_auth` ask tempeh about each request and keep forwarding it themselves. [More](#auth-requests-nginx-traefik-caddy) |
| **Updates without downtime** | Several workers share bans, rules, decisions, counters and reputation, through the data volume or Redis, and `scripts/rollout.sh` updates them one at a time. [More](#several-workers-updates-without-downtime) |
| **Dashboard** | Built in and read-only unless you turn on changes, which go into tempeh.yaml itself. OpenID Connect or your login proxy, viewer, operator and admin roles, a Lucene search, live updates and an audit log. [More](#built-in-dashboard) |
| **MCP access** | Claude and other MCP clients read tempeh, and ban or challenge for operators who allow it, through tempeh's own OAuth 2.1 server: PKCE, audience-bound tokens, consent on the dashboard, nothing that turns protection off. [More](#mcp-access-to-tempeh) |
| **Reporting** | Prometheus metrics, a JSON stats API with top-N tables, a provisioned Grafana dashboard and a JSONL decision log for your SIEM. [More](#reporting-and-grafana) |
| **Alerts** | Escalations, attacks starting and ending, and reload failures to ~100 services through Apprise, batched and safe with attacker-controlled text. [More](#alerts-apprise) |
| **Log shipping** | Decisions, the audit trail and tempeh's own log to syslog, Graylog (GELF), Loki or any JSON-lines collector; older decisions read back from Graylog, Loki, OpenSearch or Elasticsearch. [More](#log-shipping-syslog-gelf-loki) |
| **Privacy** | Credentials and secret-looking parameters redacted, only cookie names kept, no telemetry. `privacy.addresses: pseudonymize` puts a keyed hash, its key changed daily, in place of every client address. [More](#privacy) |
| **Footprint** | A distroless image, about 15 MB to pull, non-root on a read-only filesystem. About 100 µs per request with every rule loaded. |

---

## Architecture

```mermaid
flowchart LR
    Client([Clients])

    subgraph Kernel["Linux kernel · nftables"]
        NFT["inet tempeh<br/>drop sets, expiring"]
    end

    subgraph Tempeh["tempeh · Go · :8080 / :8443"]
        Edge["Edge<br/>TLS · JA4 capture · limits"]
        Engine["Engine<br/>identity · counters · bans<br/>CEL + Sigma · score"]
        Admin["Admin API :9000"]
    end

    Enforcer["tempeh enforce<br/>CAP_NET_ADMIN"]
    Proxy["nginx / Caddy / Traefik"]
    Services[("Your services")]
    Events[("events.jsonl<br/>SIEM · simulate")]
    Monitoring["Prometheus + Grafana"]
    Apprise["apprise-api<br/>Discord · ntfy · Matrix · …"]
    Logs["Log systems<br/>syslog · Graylog · Loki · Vector"]
    CLI(["tempeh ctl"])

    Client --> NFT --> Edge --> Engine
    Engine -->|allow / tarpit| Proxy --> Services
    Engine --> Events
    Engine -->|alerts| Apprise
    Engine -->|decisions · audit · logs| Logs
    CLI --> Admin
    Monitoring -->|/metrics · /v1/stats| Admin
    Enforcer -->|long-poll /v1/blocklist| Admin
    Enforcer --> NFT
```

tempeh and the enforcer are the same binary. tempeh itself stays unprivileged; only the enforcer container may change firewall rules.

---

## Quick start

Four steps: install tempeh, start it, check that it decides as it should,
then choose where it sits in front of your sites. After
[Next steps](#next-steps) come the example stack's profiles and endpoints,
and the reference for running tempeh as the first hop.

> [!NOTE]
> Requires Docker and Docker Compose. Kernel blocking needs a Linux host.

### On your own host

The setup assistant asks how tempeh should run and writes the files for it:

```sh
./setup.sh                       # a few questions, each with a default; writes compose.yml, config/ and .env
docker compose up -d --build
```

Each question has a default, which Enter takes. It asks about:

- one instance, a cluster of 2 to 9 workers, or workers on several hosts
  that share their state through Redis (Valkey);
- where TLS ends (at tempeh, at Caddy with automatic certificates, or at a
  proxy such as Cloudflare in front), and the load balancer that follows;
- your upstream and the Docker network it is on, the ports and the site
  names;
- the dashboard, and whether tempeh writes its changes into
  [tempeh.yaml](#written-into-tempehyaml) (`config/tempeh/`, by default);
- GeoIP, kernel blocking, alerts, and this documentation as a site of its
  own.

`./setup.sh --defaults` takes every default: two workers behind HAProxy, a
self-signed certificate and a demo site. Run it again to change your
answers. It keeps a backup of every file it replaces (`<file>.bak-<time>`).
At the end it checks the new `compose.yml` with `docker compose` and prints
the next steps, with the commands for the setup you chose.

### Or try the example stack

To try tempeh as it is, with a demo site behind it:

```sh
cp compose.yml.example compose.yml
docker compose up -d --build     # :8080 (HTTP) and :8443 (HTTPS): HAProxy, two tempeh workers, nginx
scripts/demo.sh                  # send normal and malicious requests
docker compose exec tempeh-a tempeh ctl events
docker compose exec tempeh-a tempeh ctl why <request-id>
scripts/rollout.sh --build       # later: rebuild and update the workers one at a time, without downtime
```

[Default endpoints](#default-endpoints) lists where everything answers, and
[Optional profiles](#optional-profiles) adds monitoring, kernel blocking,
alerts and these docs.

The image build downloads the SigmaHQ web rules and builds this
documentation, which the dashboard serves (`--build-arg SIGMA_SYNC=false
--build-arg DOCS=off` for an offline build). They run in shadow mode until the runtime sync brings
them ([Keeping the SigmaHQ rules current](#keeping-the-sigmahq-rules-current)).
State (events, bans, the admin token) lives in the `/data` volume, which both
workers share.

### Check that it works

Both setups publish the first worker's admin API on `127.0.0.1:9000`.
`/healthz` there needs no token and answers `ok` (`503 draining` while the
worker stops):

```sh
curl http://127.0.0.1:9000/healthz
```

Then send some traffic through it and look at what tempeh decided:

- `scripts/demo.sh` sends normal and malicious requests and prints the
  status code of each. It takes another base URL as its argument; the
  default is `http://localhost:8080`.
- `tempeh ctl events` lists the decisions. Either worker shows every
  decision; see [Several workers](#several-workers-updates-without-downtime).
- `tempeh ctl why <request-id>` explains one. A refused request names its
  id as the *Reference* on its page, and in `X-Tempeh-Request-Id`.

> [!NOTE]
> The demo sends every request from the same address, so reputation builds
> up and the later requests get blocked even when they would pass on their
> own. That escalation is intended.

### Next steps

Choose where tempeh sits:

| Your setup | Read |
| --- | --- |
| tempeh takes the traffic first and passes it to your reverse proxy | [In front of your reverse proxy](#in-front-of-your-reverse-proxy), then [Several sites, one certificate each](#several-sites-one-certificate-each) |
| Your reverse proxy stays the entry point and sends some sites through tempeh | [Behind your reverse proxy](#behind-your-reverse-proxy) |
| Your reverse proxy keeps forwarding and only asks tempeh about each request | [Auth requests](#auth-requests-nginx-traefik-caddy) |
| Several workers, updates without downtime | [Several workers](#several-workers-updates-without-downtime) |

Before tempeh faces the internet, go through
[Running it for real](#running-it-for-real). How tempeh judges a request is
in [How a decision is made](#how-a-decision-is-made), and every key is in
[Configuration](#configuration).

### Optional profiles

| Profile | Adds | Command |
| --- | --- | --- |
| `monitoring` | Prometheus and Grafana with the tempeh dashboard | `docker compose --profile monitoring up -d` |
| `kernel` | the nftables enforcer (Linux host) | `docker compose --profile kernel up -d` |
| `notify` | apprise-api for alerts | `docker compose --profile notify up -d` |
| `docs` | this documentation as a site of its own, at http://127.0.0.1:8000 (the dashboard has it under `docs/` anyway) | `docker compose --profile docs up -d --build` |

### Default endpoints

| Service | URL |
| --- | --- |
| tempeh (HTTP, through `lb`) | <http://localhost:8080> |
| tempeh (HTTPS, self-signed in the demo) | <https://localhost:8443> |
| Admin API of `tempeh-a` / `tempeh-b` (localhost only) | <http://127.0.0.1:9000>, <http://127.0.0.1:9001> |
| Health check | <http://127.0.0.1:9000/healthz> |
| Grafana (`monitoring`, admin/admin) | <http://127.0.0.1:3000> |
| Prometheus (`monitoring`) | <http://127.0.0.1:9090> |
| apprise-api (`notify`, internal) | `http://apprise:8000` |

### In front of your reverse proxy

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
on those stay quiet.

**What your proxy gets.** tempeh sets these headers on every request it
passes on, for nginx to log or route on:

| Header | Value |
| --- | --- |
| `X-Forwarded-For` | the client's address; a chain from `trusted_proxies` is kept, and the peer added |
| `X-Real-IP` | the client's address as tempeh resolved it |
| `X-Forwarded-Host`, `X-Forwarded-Proto` | the request's host and scheme |
| `X-Tempeh-Request-Id`, `-Score`, `-Category`, `-JA4` | tempeh's decision; `-JA4` only when there is one |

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
`X-Forwarded-Ssl`, `X-Original-URL`, `X-Rewrite-URL` and `CF-IPCountry`.
`Forwarded` and the `X-Forwarded-*` headers in the table above are always
tempeh's own.

</details>

On nginx, trust the header from tempeh only (see
[`deploy/nginx.conf`](deploy/nginx.conf)):

```nginx
set_real_ip_from 127.0.0.1;   # the address tempeh connects from
real_ip_header   X-Forwarded-For;
```

To keep your reverse proxy as the entry point and send only some sites
through tempeh, see [Behind your reverse proxy](#behind-your-reverse-proxy).

### HTTP/3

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

### Several sites, one certificate each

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

### Services hosted elsewhere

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
| `guarded` | Every connection to its addresses is checked, as for a route added on the dashboard (below), which writes it. |

Point the host's DNS at tempeh. Keys are host names or `*.domain`, which
stands for the subdomains and not for the domain itself. A name of its own
wins over `*.domain`, and the closest `*.domain` over a wider one. Hosts
without a route go to `upstream`. A reload takes up changed routes.

A host can also send its requests to several places by path, method or a
condition: see [Routes and backends](#routes-and-backends).

Things to know about a service you don't run yourself:

- **`host` changes what the service sees.** tempeh turns a redirect to that
  name back into one to the visitor's, so visitors stay behind tempeh. It
  doesn't change cookies with a `Domain`, or links in pages.
- **It gets what your own upstream gets:** the visitor's address in
  `X-Forwarded-For` and `X-Real-IP`, and the `X-Tempeh-*` headers. tempeh's
  own cookies are not forwarded.
- **The way around tempeh stays open.** Anyone who knows the service's own
  address can skip tempeh, unless the service only accepts your traffic.

#### Routes added on the dashboard

With `dashboard.actions` on, *configure* → *upstreams* adds and removes
routes, as do `POST /v1/routes` and `tempeh ctl routes`. Adding a route also
serves its host when `hosts` lists names. The *Hosts* list says where each
name goes: the local proxy (`upstream`) or a route's upstream.

Where they are kept:

- **Where tempeh may write its config file,** they are
  [written into tempeh.yaml](#written-into-tempehyaml) as `routes.<host>`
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

#### Editing routes and backends on the dashboard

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

### When an upstream's certificate is expired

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

### Several upstreams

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

#### Weights and backups

Requests take the addresses one after the other, `weight` (1 to 100,
default 1) times each, spread out rather than in runs: weights 3 and 1 give
a, a, b, a. Each address keeps its own connections open. `upstream_balance`
picks another way, the fewest requests in flight, a slow start and sticky
visitors: see [Balancing](#balancing).

An upstream has at most 32 addresses, each listed once. All of them need
the same path, as a request keeps its own whichever address it goes to.

Backups (`backup: true`) take requests only while every other address is
out, in the order listed. At least one address is no backup.

`TEMPEH_UPSTREAM` takes several addresses, comma separated (weight 1, no
check). Routes added on the dashboard have one address.

#### When an address fails

An address a request fails at is left out for `upstream_fail_timeout` (10s,
1s to 10m): one that refuses the connection, breaks it or does not answer
in time. Then it gets requests again, and an answer brings it back. While
every address is out, the one that may be tried again soonest is tried
rather than none.

A request whose body ends on the client's side (the
[body limits](#request-bodies) refuse the rest, or the client stops
sending) leaves no address out.

The next address takes over a request the first never got (it could not
connect), and a GET, HEAD or OPTIONS without a body that got no answer. A
request with a body is never sent twice, since the first address may have
read it: it gets tempeh's 502, and the next request goes elsewhere. A
request that timed out is not tried again either, as the next address
would wait as long.

#### Checking each address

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

#### What every address shares

Settings for one upstream hold for each of its addresses:
`upstream_tls_verify`, `upstream_sni_from_host` (every address then
https://, and the check needs a `host` to ask for), and `host: upstream` on
a route, which sends each address its own name.

Sessions an app keeps in its own memory need the app to share them (a
database, Redis), as a visitor may reach either address. Or keep a visitor
on one address with `sticky` (see [Balancing](#balancing)).

#### Watching the addresses

tempeh logs when an address is left out, fails or passes its check, and
answers again. `tempeh_upstream_up` on `/metrics` is 1 while an address is
in use. *system* → *status* and `tempeh ctl status` list every address with
its weight, its health check and whether it is in use, and for one left out
why and until when, as the worker answering sees it.

### Leaving your proxy's sites as they are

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

## Behind your reverse proxy

tempeh doesn't have to be the first hop. Your reverse proxy can stay the
entry point and send selected sites through tempeh and back. That fits when:

- a CDN such as Cloudflare terminates TLS anyway;
- you want to try tempeh on one or two sites before it handles everything;
- you don't want to hand TLS and certificates to tempeh yet.

```mermaid
flowchart LR
    Client([client]) --> Front["nginx :443<br/>TLS · security headers · error pages"]
    Front -->|site.example.com| Tempeh["tempeh :8080<br/>allow · tarpit · block"]
    Tempeh -->|Host is kept| Inner["nginx :8081<br/>internal listener, routes by Host"]
    Inner --> Service[(your service)]
```

Sites without the include keep working exactly as before. To roll a site
back, put its locations back into the public block.

**What you give up.** tempeh never sees the client's connection, so these
stay quiet for requests the proxy forwards:

- JA4, as tempeh never sees the TLS handshake (unless the proxy computes it
  and sends `ja4_header`);
- the checks on the TCP SYN, the HTTP/2 settings and the round trips
  (`ua_tls_mismatch`, `ua_h2_mismatch`, `ua_os_mismatch`, the round-trip
  gap);
- kernel blocking, because every packet comes from the proxy.

Scoring, Sigma, policies, reputation, bans, alerts and stats all work, and
client addresses come from the proxy.

The examples use nginx and tempeh as containers on a shared Docker network
with fixed addresses, because `trusted_proxies` and `set_real_ip_from` take
addresses:

| Container | Address |
| --- | --- |
| nginx | `172.30.0.10` |
| tempeh | `172.30.0.11` |

### 1. tempeh

```yaml
# tempeh.yaml (start from the one in the image: docker cp <container>:/etc/tempeh/tempeh.yaml .)
listen:
  http: ":8080"
  https: ""                           # the proxy terminates TLS
upstream: "http://172.30.0.10:8081"   # nginx's internal listener
trusted_proxies: ["172.30.0.10"]      # nginx may set X-Forwarded-For
hosts: [example.com, "*.example.com"] # other names get 421
admin:
  listen: ":9000"                     # not published: tempeh ctl inside, health checks from the network
```

Keep `admin.listen` on all interfaces and leave the port unpublished. A
load balancer in front checks `/healthz` there (see [Several
workers](#several-workers-updates-without-downtime)), and with
`127.0.0.1:9000` it would find every worker down. Everything but `/healthz`
needs the admin token; `admin.metrics_auth` closes `/metrics` too when other
containers share the network.

```yaml
# compose.yml next to it
services:
  tempeh:
    image: tempeh:dev
    restart: unless-stopped
    volumes:
      - ./tempeh.yaml:/etc/tempeh/tempeh.yaml:ro
      - tempeh-data:/data
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    networks:
      proxy:
        ipv4_address: 172.30.0.11   # no ports: only nginx talks to tempeh

networks:
  proxy:
    name: proxy
    external: true   # the network nginx is already on

volumes:
  tempeh-data:
```

Start tempeh before you reload nginx. Otherwise the switched sites answer
with 502 until it's up.

#### Which names tempeh serves

`hosts` lists the names tempeh serves; `*.example.com` stands for the
subdomains, so the example lists `example.com` too. Empty, every name is
served. A request naming another one gets 421 and never reaches nginx, whose
default `server` would otherwise answer it. So does a request whose `Host`
is no usable name at all, even with `hosts` empty.

A browser sees the *page not found* page, in its language; a script a line
of text. The request costs the client nothing: a name missing from `hosts`
is as likely as a scanner's guess.

This matters for MCP and login endpoints. They are set up for a host, and
the same path under a name tempeh doesn't know would reach the app without
their checks. Endpoint paths are compared the way lenient routers compare
them: `/MCP`, `/mcp/` and `/mcp;x=1` are all `/mcp`.

**Hosts not served.** The dashboard's *configure* → *hosts* lists the names
refused in the last 24 hours, busiest first, with a `hosts:` line to copy
that adds them to what is served now. Add yours. The rest are guesses,
which *hide* takes off the list in this browser (*show hidden* brings them
back). A name served since leaves the list at once.

**Changing the list without a restart.** A reload (`tempeh ctl reload`, the
dashboard's *reload rules*, SIGHUP or `watch_rules`) takes up a changed
`hosts` in tempeh.yaml.

With `dashboard.actions` on, the dashboard's *Hosts* section adds and
removes names too, as does `POST /v1/hosts`, and every refused name in
*Hosts not served* has a *serve* button. Where tempeh may write its config
file, the names go [into `hosts` there](#written-into-tempehyaml), those
already in it included. Otherwise they are kept in `hosts.json` next to
`state.bans_file`, shared by all workers (through Redis with
`cluster.redis`), and served next to the ones in tempeh.yaml, which stay
fixed there.

Adding the first name to an empty list asks first: from then on only the
listed names are served, so it takes along the names served in the window
shown.

The field over the list finds names as you type: any part of one, or a full
name such as `a.apps.example.com`, which also finds the `*.apps.example.com`
that serves it. For admins, *serve* adds what is typed. Viewers get the
search alone.

### 2. nginx

Once, at `http` level in `nginx.conf` (WebSocket upgrades):

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

A shared snippet for every site that goes through tempeh,
`/etc/nginx/snippets/tempeh.conf`:

```nginx
proxy_pass http://172.30.0.11:8080;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $remote_addr;   # the client, as nginx resolved it
proxy_set_header X-Request-ID $request_id;       # one id from the access log to the backend
proxy_set_header X-Forwarded-Proto $scheme;      # https: tempeh holds browsers to what they send over it
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
```

Each site gets two `server` blocks with the same `server_name`:

```nginx
# public: TLS, headers and error pages stay here
server {
    listen 443 ssl;
    server_name site.example.com;
    ssl_certificate     /etc/letsencrypt/live/site.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/site.example.com/privkey.pem;

    # add_header ...;                          # security headers: here, not on 8081
    # error_page 502 504 /tempeh-down.html;   # tempeh itself down; tempeh has pages for the rest

    location / {
        include /etc/nginx/snippets/tempeh.conf;
    }

    # server-sent events: no buffering, long timeout
    # location /api/events {
    #     include /etc/nginx/snippets/tempeh.conf;
    #     proxy_buffering off;
    #     proxy_read_timeout 1d;
    # }
}

# internal: tempeh comes back here; your previous locations, almost unchanged
server {
    listen 8081;
    server_name site.example.com;
    access_log off;                   # already logged on 443

    set_real_ip_from 172.30.0.11;     # trust tempeh only
    real_ip_header   X-Real-IP;       # set by tempeh to the resolved client

    location / {
        proxy_pass http://app:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;               # not $scheme
        proxy_set_header X-Request-ID      $http_x_request_id;  # not $request_id
    }
}
```

> [!WARNING]
> Don't add `listen 8081` to the public block. That sends requests in a
> loop between nginx and tempeh.

Port 8081 isn't published, so only containers on the network can reach it.
Then:

```sh
nginx -t && nginx -s reload
docker compose exec tempeh tempeh ctl events -n 20   # your real address should show up here
```

### Things that differ from a direct setup

**`X-Forwarded-Proto`.** nginx talks plain HTTP to tempeh. With
`X-Forwarded-Proto $scheme` in the snippet, tempeh knows the client came
over HTTPS and passes `https` on. On 8081, though, `$scheme` is `http`. Set
`https` explicitly in the internal block, or apps and SSO proxies (OAuth
redirects, `X-Original-URL`) build `http://` links.

**Client address.** In the public block, nginx sends `$remote_addr`: the
address it resolved itself, from the TCP peer or a CDN header. tempeh reads
`X-Forwarded-For` from the right and only trusts `trusted_proxies`. In the
internal block, `X-Real-IP` gives your services the resolved client.

`set_real_ip_from` sits in the server block because there it replaces any
list inherited from `http` level, for example Cloudflare's ranges with
`real_ip_header CF-Connecting-IP`. nginx allows only one `real_ip_header`
per level, so the internal block gets its own.

**Request ids.** Pass the public block's `$request_id` along and read it
back as `$http_x_request_id`. Your backend then logs the same id as the
access log. tempeh's own id is in `X-Tempeh-Request-Id`, for
`tempeh ctl why`.

**Streaming.** WebSockets and server-sent events pass through tempeh.
Disable buffering for SSE in the public block, as before.

**Timeouts.** tempeh expects each request, including its body, within
`limits.read_timeout` (60 s). Raise it if you accept large uploads, or give
the upload paths a route with `timeout.read`.

tempeh waits up to 60 s for the response headers from the upstream.
Endpoints that take longer get a 504, whatever `proxy_read_timeout` says:
raise `upstream_timeout.response`, or give them a route with
`timeout.response` (see [Timeouts](#timeouts)).

**Error pages.** tempeh shows its own pages for its 403 and for an upstream
that doesn't answer, and with `pages.errors` for your services' errors too
(see [Pages](#pages)). `proxy_intercept_errors` on the public block would
replace them with nginx's. To keep tempeh's, give the public block an
`error_page` only for 502 and 504, for when tempeh itself is down. The
internal block passes status codes through unchanged.

**Logs.** The public block logs every request. Use `tempeh ctl events`, or
[log shipping](#log-shipping-syslog-gelf-loki), for tempeh's view (score,
rules, category).

To run two workers in this layout, so updates don't interrupt the sites, see
[Behind your reverse proxy, with two workers](#behind-your-reverse-proxy-with-two-workers).

**Moving to tempeh as the entry point later:**

1. Publish tempeh's ports (`"80:8080"`, `"443:8443"`) and give it the
   certificates (see [Running it for real](#running-it-for-real)).
2. Remove `ports:` from nginx.
3. Set `trusted_proxies` back to `[]`.

The internal `8081` blocks can stay as they are. Sites behind a CDN keep the
layout above.

---

## Routes and backends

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

#### How a route is chosen

First the host, as before: its own name, else the closest `*.domain`. Hosts
without a key in `routes` go to `upstream`. Then the first route of the host
whose `path`, `methods` and `when` all hold, in the order listed. A route
without any of the three takes everything that reaches it.

When no route of the host holds, tempeh answers 404, *Nothing is served at
this address*, and the request goes nowhere. It counts for the client as an
upstream's 404 would, and the decision's reason says
`no route of the host takes this request`. A host meant to send everything
somewhere ends its list with a route without conditions.

#### Route conditions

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
| `req` | `ip`, `method`, `scheme`, `host`, `host_normalized`, `path`, `path_normalized`, `path_decoded`, `query`, `query_decoded`, `uri`, `proto`, `ua`, `headers`, `header_names` |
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

#### Backends and route keys

A route names a backend (`backend: api`) or has an upstream of its own
(`upstream`, with `health`, `host`, `sni_from_host` and `tls_verify` as in
[Services hosted elsewhere](#services-hosted-elsewhere) and
[Several upstreams](#several-upstreams)), not both. A backend takes the
same settings. Every route naming it shares its addresses, its health
checks and what each address has been through: one check per address,
however many routes.

| Key | What it does |
|---|---|
| `name` | What `req.backend` says for the requests it takes; default: the backend's name |
| `path`, `methods`, `when` | The conditions above; all must hold |
| `strip_prefix` | Takes `path` off before the request goes upstream ([Taking a path prefix off](#taking-a-path-prefix-off)) |
| `backend` | An entry of `backends`, in place of an upstream of its own |
| `upstream`, `health`, `host`, `sni_from_host`, `tls_verify` | An upstream of its own |
| `timeout` | How long to wait ([Timeouts](#timeouts)); over its backend's |
| `balance` | How to spread requests over an upstream of its own ([Balancing](#balancing)) |

A route that names a backend can't set `host`, `health`, `sni_from_host`,
`tls_verify` or `balance` itself: they belong to the backend. Route and
backend names are lowercase letters, digits, `.`, `_` and `-`, up to 63. A
key a route doesn't have fails the load, so a typo can't leave a condition
out unnoticed.

#### What routes give the rest of tempeh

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

#### Route limits

A host has 1 to 100 routes, read on reload. Routes added on the dashboard
send a whole host to one address. Auth requests (nginx `auth_request` and
its kind) are never forwarded by tempeh, so routes don't apply to them and
`req.backend` stays empty.

### Timeouts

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
| `idle` | an upgraded connection (a WebSocket) carrying nothing either way | none | 1s to 24h |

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
long; a byte either way starts it over. Without it, as before, a silent
WebSocket stays open until either side closes it. An app that pings (every
30 s, say) keeps its connections with an `idle` of a few minutes, and the
ones left behind go.

> [!NOTE]
> Rolling updates stop a worker after `listen.drain` (5 s): a request still
> waiting on a long `response` there is cut. Give `drain` as long as the
> longest request that must finish, or retry those in the client.

### Balancing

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
| `method: round_robin` | in turn, by weight, as in [Several upstreams](#several-upstreams) | the default |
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
  in flight and, during a slow start, the share it takes.

### Draining and maintenance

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

### Taking a path prefix off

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

## Auth requests (nginx, Traefik, Caddy)

Your reverse proxy can also keep forwarding requests itself and only ask
tempeh about each one: nginx with `auth_request`, Traefik with `forwardAuth`,
Caddy with `forward_auth`. tempeh answers `200` to let the request through,
or `403` with the page to show, the challenge or the blocked page. The path
to your services stays as it is, and removing a few lines takes tempeh out
again.

```mermaid
flowchart LR
    Client([client]) --> Proxy[proxy]
    Proxy -->|200| Service[(your service)]
    Proxy -->|asks| Tempeh["tempeh :8080<br/>/.tempeh/auth"]
    Tempeh -->|200, or 403 with the page| Proxy
```

```yaml
# tempeh.yaml
listen:
  http: ":8080"
  https: ""
trusted_proxies: ["172.30.0.10"]   # the proxy that asks; only it may
auth:
  enabled: true                    # answer at /.tempeh/auth and /.tempeh/page
```

**What the proxy sends.** It names the request it asks about in
`X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host` and
`X-Forwarded-For`; Traefik and Caddy send them on their own. All other
headers are the request's own, so the clearance cookie, the User-Agent and
`Accept-Language` arrive with the question.

A question from a peer not in `trusted_proxies` gets `403`
(`only trusted_proxies may ask`), and one without `X-Forwarded-Method` and
`X-Forwarded-Uri` gets `400`.

**Paths under `/.tempeh/`** carry the answers to challenges and shared
links, and must reach tempeh directly. A question about a challenge's
answer (a `POST` of the proof of work, or the wait's `GET` with its `wait`
and `to`) gets `200` without a decision; any other spelling is judged.

> [!IMPORTANT]
> `/.tempeh/auth` and `/.tempeh/page` are for the proxy alone. In the
> examples below a visitor never reaches them (nginx: `internal`, Traefik:
> left out of the router, Caddy: `404`). Otherwise a visitor could ask
> tempeh what it thinks of a request of their choosing and read the score.

### nginx

nginx drops the body of an `auth_request` answer. tempeh therefore adds a
ticket (`X-Tempeh-Page`) to every refusal, and nginx fetches the page with
it; a ticket is good for a minute. The headers for both,
`/etc/nginx/snippets/tempeh-ask.conf`:

```nginx
proxy_set_header X-Forwarded-Method $request_method;
proxy_set_header X-Forwarded-Uri    $request_uri;
proxy_set_header X-Forwarded-Host   $host;
proxy_set_header X-Forwarded-Proto  $scheme;
proxy_set_header X-Forwarded-For    $remote_addr;
proxy_pass_request_body off;        # tempeh judges the request, not its body
proxy_set_header Content-Length "";
```

```nginx
server {
    listen 443 ssl;
    server_name site.example.com;
    # ssl_certificate ...;

    location / {
        auth_request /.tempeh/auth;
        auth_request_set $tempeh_page  $upstream_http_x_tempeh_page;
        auth_request_set $tempeh_score $upstream_http_x_tempeh_score;
        error_page 401 403 = @tempeh_page;

        proxy_pass http://app:3000;                    # as before
        proxy_set_header Host $host;
        proxy_set_header X-Tempeh-Score $tempeh_score;  # optional, for the app
    }

    location = /.tempeh/auth {          # the question; internal: not reachable from outside
        internal;
        proxy_pass http://172.30.0.11:8080;
        include /etc/nginx/snippets/tempeh-ask.conf;
    }

    location @tempeh_page {             # the page for a refusal
        rewrite ^ /.tempeh/page break;
        proxy_pass http://172.30.0.11:8080;
        proxy_set_header X-Tempeh-Page $tempeh_page;
        include /etc/nginx/snippets/tempeh-ask.conf;
    }

    location /.tempeh/ {                # the answers to challenges
        proxy_pass http://172.30.0.11:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

`error_page` also catches a `403` from your app if the location sets
`proxy_intercept_errors on`. Such a request has no ticket, and the visitor
gets tempeh's "no valid page ticket". Keep that setting off in locations
with `auth_request`, or give the app's errors their own `error_page` per
status.

### Traefik

A `forwardAuth` middleware on the site's router. A second router, longer and
so preferred, sends `/.tempeh/` to tempeh:

```yaml
# dynamic configuration (file provider)
http:
  middlewares:
    tempeh:
      forwardAuth:
        address: "http://172.30.0.11:8080/.tempeh/auth"
        authResponseHeaders: [X-Tempeh-Score, X-Tempeh-Category, X-Tempeh-Request-Id]
  routers:
    site:
      rule: "Host(`site.example.com`)"
      middlewares: [tempeh]
      service: app
    site-tempeh:
      # Not the proxy's own /.tempeh/auth and /.tempeh/page: asked by a
      # visitor, they are judged on the site's router like any other path.
      rule: "Host(`site.example.com`) && PathPrefix(`/.tempeh/`) && !Path(`/.tempeh/auth`) && !Path(`/.tempeh/page`)"
      service: tempeh
  services:
    app:
      loadBalancer:
        servers: [{url: "http://app:3000"}]
    tempeh:
      loadBalancer:
        servers: [{url: "http://172.30.0.11:8080"}]
```

With Docker labels it is the same: the middleware on the app's router, and
a router for ``PathPrefix(`/.tempeh/`)`` to tempeh.

### Caddy

```
site.example.com {
	handle /.tempeh/* {
		@ask path /.tempeh/auth /.tempeh/page
		respond @ask 404 # the proxy's own questions, not visitors'
		reverse_proxy 172.30.0.11:8080
	}
	handle {
		forward_auth 172.30.0.11:8080 {
			uri /.tempeh/auth
			copy_headers X-Tempeh-Score X-Tempeh-Category X-Tempeh-Request-Id
		}
		reverse_proxy app:3000
	}
}
```

Traefik and Caddy show the visitor tempeh's `403` as it is, page included.

### What differs

- **Like [behind your reverse proxy](#behind-your-reverse-proxy):** there
  is no JA4 (unless the proxy sends `ja4_header`) and no kernel blocking.
  `trusted_proxies` has to list the proxy.
- **No bodies.** The proxy sends none, so the
  [body checks](#request-bodies), form fields in rules and the
  [MCP checks](#mcp-servers) don't apply.
- **No responses.** tempeh never sees your app's answer. Rules on the
  status, the error and 404 counters, [learned costs](#costs) and the
  check of session cookies don't apply. Fixed costs from `costs.routes` do.
- **Every refusal is a `403`**, as a proxy takes nothing but 2xx, 401 and
  403 for an answer. A host not in `hosts` and a client over
  `limits.max_inflight_per_client` get the blocked page, not 421 or 429,
  and the [labyrinth](#labyrinth) becomes a block.
- **No Privacy Pass.** A proxy passes no 401 on, so a
  [Private Access Token](#without-the-wait-privacy-pass) can't stand in for
  the challenge; the visitor solves it as everyone else does.
- **The cookie reaches your app.** tempeh can't take the clearance
  (`tempeh_clearance`, or `challenge.cookie`) out of a request it doesn't
  forward. It is signed and bound to the client, so it is no use to the app
  or to anyone who reads it there.
- **Tarpit** holds the answer to the question, so the proxy waits with it.
  With `tarpit.then: forward` the answer is then `200`.
- **What the upstream would have been told** comes with every `200`:
  `X-Tempeh-Request-Id`, `-Score`, `-Category` and, with a JA4, `-JA4`.
  `auth_request_set`, `authResponseHeaders` or `copy_headers` pass them on.
- **Restart, not reload.** `auth.enabled` and `trusted_proxies` take effect
  when tempeh starts.

The examples above were run against nginx 1.27, Traefik 3.1 and Caddy 2.8,
with a browser with and without JavaScript.

---
## Several workers, updates without downtime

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

### How a rollout stays seamless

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

### What the workers share

Shared through files in `/data`, changed under a lock:

| Shared | How |
| --- | --- |
| **Bans** | `ctl ban` on any worker applies on all of them within `cluster.sync` (1 s). Hits add up. |
| **Rule modes, uploaded and synced Sigma rules** | `ctl rule`, `ctl sigma add/rm` and `ctl sigma sync` on any worker; the others reload. One worker downloads the SigmaHQ rules for all. |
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
> state above too, see [Several hosts (Redis)](#several-hosts-redis).

### The load balancer in front

[`deploy/lb/`](deploy/lb) has one for each choice `setup.sh` offers:

| | TLS ends at | Keeps a client on one worker | Notices a worker stopping | |
| --- | --- | --- | --- | --- |
| [HAProxy](deploy/lb/haproxy.cfg) (default) | tempeh | yes (source hash) | before it stops: checks `/healthz` every second | recommended |
| [nginx](deploy/lb/nginx.conf) | tempeh | yes | when it refuses a connection | no health checks in the free version |
| [Traefik](deploy/lb/traefik.yml) | tempeh | no (round robin) | when it refuses a connection | the workers then need Redis, which shares each client's numbers |
| [Caddy](deploy/lb/Caddyfile) | Caddy, with automatic certificates | yes (client IP hash) | before it stops: checks `/healthz` | tempeh loses the TLS and TCP signals |

**What you keep, and what Caddy costs.** HAProxy, nginx and Traefik pass
connections through untouched, with a PROXY protocol header in front.
tempeh still terminates TLS, so JA4 keeps working. Kernel blocking keeps
working too, because the balancer runs on the same host and the packets
still come from the client's address.

Caddy terminates TLS and sends `X-Forwarded-For`: certificates without any
work, at the price of JA4, the HTTP/2 and TCP fingerprints and the round
trip signals.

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
connection with the header (v1 or v2). Everyone else connects as usual.
tor's header for an onion service goes to a listener of its own,
`listen.onion` (see [Onion services](#onion-services-tor)).

### Behind your reverse proxy, with two workers

`setup.sh` writes this for you when TLS ends at your proxy (choose "Somewhere
else already"); here is what it amounts to.

For the [layout above](#behind-your-reverse-proxy), run two tempeh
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
[`scripts/rollout.sh`](scripts/rollout.sh) next to your `compose.yml` for
updates.

**Coming from one worker:** stop the old `tempeh` service and start the two
new ones on the same volume. Bans, rule modes and tokens carry over. The old
`events.jsonl` is read by both workers, so its decisions stay in the
dashboard, listed as an unnamed worker for a day.

---

## Several hosts (Redis)

With `cluster.redis`, the workers share their state through Redis or
Valkey (7 or later) instead of a data volume, so they can run on different
hosts. They also share what each worker otherwise keeps to itself, so the
load balancer no longer has to keep a client on one worker.

```yaml
cluster:
  node: a                 # or TEMPEH_NODE; one name per worker
  redis:
    url: redis://tempeh@redis.internal.example.com:6379/0   # or TEMPEH_REDIS_URL
    password_file: /run/secrets/redis_password
```

| Key under `cluster.redis` | What it does | Default |
| --- | --- | --- |
| `url` | `redis://[user:password@]host[:port][/db]`, or `rediss://` for TLS; or `TEMPEH_REDIS_URL` | none: no Redis |
| `password_file` | the password, when the URL has none (not both) | |
| `ca_file` | the CA of the server's certificate, for `rediss://` | the system's |
| `prefix` | starts every key (`tempeh:…`), so several clusters can share a server; letters, digits, `_`, `.` and `-` | `tempeh` |
| `events` | decisions the shared stream keeps, at least 1000 | 100 000 |

`cluster.redis` needs `cluster.node`: a name per worker.

> [!IMPORTANT]
> Whoever can read tempeh's keys can act as its admin (the token is there)
> and sign clearances, so keep Redis on a private network. Use `rediss://`
> for TLS (`ca_file` for a private CA) and an ACL user that may only touch
> tempeh's keys (with another `prefix`, change `~tempeh:*` to match).

```text
ACL SETUSER tempeh on >secret ~tempeh:* resetchannels +@all -@admin -@dangerous
```

### What Redis shares

**Counts.** A worker sees the others' numbers within `cluster.sync` (1 s).

| | Shared through Redis |
| --- | --- |
| **Per client** | requests, errors, 404s, distinct paths and cost per minute, early retries after a `Retry-After`, and reputation |
| **Per swarm** | every count and share, the distinct clients and URIs, and the swarm's reputation. The same for each network (`client.net_*`). |
| **Verified operators and MCP sessions** | the per-minute rates in `client.operator_rate_1m` and `mcp.rate_1m` |
| **Correlation counts** | what each worker counted for the [correlation rules](#correlation-rules), per group: every worker adds the others' counts to its own |
| **GreyNoise** | its answers (`greynoise:<address>`, for `greynoise.cache`), the day's count of lookups (`greynoise:day:<date>`), and per key what GreyNoise said it has left, a pause till it renews and the pace's next turn (`greynoise:allowance:…`, `greynoise:paused:…`, `greynoise:next:…`) |
| **Lookups** | per service as for GreyNoise, under its id: its answers (`<id>:<address>`), the day's count (`<id>:day:<date>`), what it has left, its pause and its pace (`<id>:allowance:…`, `<id>:paused:…`, `<id>:next:…`) |
| **Reports to AbuseIPDB** | an address reported within the cooldown, and the day's count (`report:abuseipdb:ip:<address>`, `report:abuseipdb:day:<date>`; with `dry:` after `abuseipdb:` in a dry run) |

A worker that is replaced, even on an empty disk, finds its predecessor's
numbers. Distinct clients and URIs are merged, so a client seen by two
workers counts once, and `ctl swarms` on any worker lists every swarm.
GreyNoise and the other lookups ask about an address once between the
workers, `daily_limit` is theirs together, and one worker takes each turn of
the pace ([GreyNoise](#greynoise), [Lookups](#lookups)).

**State.**

| | Shared through Redis |
| --- | --- |
| **Kernel blocklist** | a client one worker escalates is on every worker's list, so `tempeh enforce` on each host blocks it. `ctl unblock` on any worker removes it everywhere. |
| **Bans, rule modes** | as with a shared volume, without the files. Hits add up. |
| **Upstream addresses drained or in maintenance** | in the `servers` hash: an address held on one worker is held on every one |
| **Repeat offenders** | how many bans in a row each client had, in the `offenders` hash: a client one worker banned is banned longer by every worker next time |
| **Privacy key** | with `privacy.addresses: pseudonymize`, the day's key of the pseudonyms, in the `privacy` hash, so every worker gives a client the same one |
| **Uploaded Sigma rules** | written to every worker's `sigma.custom_dir` |
| **SigmaHQ sync** | one worker downloads the rules, checks them and publishes the set. The others write it to their `sigma.sync.dir` and reload. |
| **Tokens and keys** | the admin and read tokens, the challenge key (a clearance from one worker counts on all) and the key behind the distinct counts of clients and swarms |
| **Secrets set on the dashboard** | the Apprise server, its destinations and key ([Alerts](#alerts-apprise)), the services' keys (GreyNoise, abuse.ch, ...) and lists' links with a token, in the `secrets` table |
| **MCP grants** | what people allowed [MCP clients](#mcp-access-to-tempeh), the codes on their way to a grant, the sign-ins waiting and registered clients (`mcp_grants`, `mcp_codes`, `mcp_requests`, `mcp_clients`): a client allowed on one worker works on all, and taken back on one it stops on all. A code or refresh token is claimed in Redis before it is used, so two hosts never both take it. |
| **Stats of past days** | closed days in the `stats-days` hash ([All of it](#all-of-it-past-the-retention)) |
| **APIs' endpoints** | what each worker learned, in the `openapi:learned` hash, saved every minute; every worker lists and drafts all of it ([What clients use](#what-clients-use-discovery)) |
| **Workers** | each announces itself every `cluster.sync` with the version it runs and since when |

A worker that has no tokens and keys takes them from Redis and writes them
to its token files, so `tempeh ctl` on every host works with the same token.
One that started while Redis was down takes the cluster's keys once it
answers; its tokens, after a restart.

A secret changed on one worker reaches the others within `cluster.sync`.
Whoever reads tempeh's keys reads the secrets too.

`ctl status` lists the workers that are running. The dashboard's *system* →
*status* shows each worker's state, version (marked when it differs from the
one you look at), start and last heartbeat.

**Streams.**

| | Shared through Redis |
| --- | --- |
| **Decisions** | a stream of the last `cluster.redis.events` decisions (100 000). The dashboard, `ctl events`, `ctl why`, `sigma test -since` and the stats on every worker show every worker's decisions. |
| **Audit records** | a stream of the last 50 000, which the [audit log](#audit-log) reads, so it shows what was changed on every worker |
| **Changes written into tempeh.yaml** | a stream of the last 1000 ([Written into tempeh.yaml](#written-into-tempehyaml)): each worker makes the others' changes in its own file |

Each worker still writes its own `events.<node>.jsonl`, for your SIEM and
for `simulate`, and its own `audit.<node>.jsonl`.

**What stays per worker:** the concurrency cap per client
(`limits.max_inflight_per_client`), the tarpit, the learned route costs,
robots.txt, alerts and the counters on `/metrics` (`sum()` them).

### How the workers sync

A request never waits for Redis. Each worker counts in memory as before
and, every `cluster.sync`, sends what changed and gets back the others'
numbers for the same clients and swarms, in one round trip.

Each worker writes only its own field of a key, so nothing is counted twice.
Keys expire when nothing in them counts any more: a few minutes after a
client's last request, later if it still has a reputation or a
`Retry-After` running. Bans, modes and the blocklist carry a version, so the
others only read them when it changes.

### When Redis is down

Every worker goes on with what it has, and requests are not slowed down.
`tempeh_cluster_redis_up` drops to 0 and the log says so once. *system* →
*status* shows *Redis unreachable* in red beside when this worker last
synced; while all is well it shows *Redis connected* and the `cluster.sync`
interval.

**Changes need Redis.** A worker that started before Redis answered serves
from its files, but refuses changes to bans, rule modes, tokens, shares,
bypasses, hosts, routes and bot rules (503, *not shared yet*) until Redis
does. Made to its file alone, a removal would come back when it joins, and a
ban or a rule mode would be lost. Meanwhile repeat offenders are not banned
(their reputation still blocks them), and a Sigma sync that would start new
rules in shadow waits.

**When Redis comes back without its data** (no persistence), the workers
give it their bans, rule modes, blocklist, keys and those tables again, as
they have them. Each worker sees the loss for itself, whoever writes first:
a set that starts again has a version far from the one the worker read
(it starts at a random number, and a write only adds one). The first gives
the set all it holds, the others what the set lacks of theirs, so nobody's
newer value is overwritten with an older one and nobody drops what the
first did not have. A removal made in the first minute after a worker saw
the loss (an unban, a revoked token, a bypass ended) holds: when a worker
that sees the loss later gives the entry back, the worker that removed it
takes it out again at its next sync, unless it was set again since. This
holds while `cluster.sync` stays well below a minute. Each
worker also keeps its files as Redis has them, so a worker that restarts
later brings back nothing that was removed.

> [!TIP]
> Turn on persistence (RDB or AOF) anyway: the decision stream and the
> counters are not restored. And a removal made in the few seconds before
> Redis lost its data can still come back from a worker that had not picked
> it up yet (`cluster.sync`), and so can a removal made for longer than a
> minute while a worker could not reach Redis. Deleting an uploaded Sigma
> rule or policy right after a loss can bring it back from a worker that
> still has its file; delete it again.

**Coming from a shared volume:** add `cluster.redis` to every worker and
restart them one at a time. The first one to reach Redis brings the bans,
rule modes, uploaded Sigma rules and tokens from its files. The shared
volume is no longer needed after that, but nothing breaks if it stays.

| Metric | |
| --- | --- |
| `tempeh_cluster_redis_up` | 1 if the last exchange with Redis worked |
| `tempeh_cluster_events_queued`, `tempeh_cluster_events_dropped_total` | decisions waiting for the stream, and the ones that never got there |

---

## Onion services (Tor)

tempeh can guard a site served as an onion service. tor runs beside tempeh
and passes every visitor to `listen.onion`, saying which circuit each
connection came through. No visitor has an address, but each circuit
becomes a client of its own, with its own counts, reputation, rate limits,
bans and challenges.

**1. tor.** Add the service to `torrc`. `HiddenServiceExportCircuitID` is what
names the circuit. The other lines are tor's own defences, which hold
before a connection reaches tempeh:

```
HiddenServiceDir /var/lib/tor/site/
HiddenServicePort 80 127.0.0.1:8090
HiddenServiceExportCircuitID haproxy
# tor's defences (tor 0.4.8 or later for the proof of work)
HiddenServicePoWDefensesEnabled 1
HiddenServiceEnableIntroDoSDefense 1
HiddenServiceMaxStreams 20
HiddenServiceMaxStreamsCloseCircuit 1
```

**2. tempeh.** Give it the port tor points to:

```yaml
listen:
  onion: 127.0.0.1:8090   # plain HTTP; the onion service is the encryption
```

`listen.onion` is an address and a port of its own, not `listen.http`'s or
`listen.https`'s, and is read at startup. If `hosts` is set, add the name in
`HiddenServiceDir/hostname` to it.

In Compose, run tor beside tempeh (tempeh's image does not contain it). With
`network_mode: service:tempeh`, tor's `127.0.0.1:8090` is tempeh's port.

`listen.onion` needs no `trusted_proxies` entry and no
`listen.proxy_protocol`: it takes a PROXY header from whoever connects, as
long as the header names a circuit.

### What tempeh makes of an onion visitor

| | For a visitor of the onion service |
|---|---|
| Its address | its circuit: `fc00:dead:beef:4dad::` plus tor's 32-bit circuit id. Events, the dashboard, bans and `ctl` use it like any address. |
| Counts, reputation, rate limits | per circuit. The /64, the unit of an IPv6 client elsewhere, holds every visitor. |
| Bans | an operator's ban of a circuit holds for that circuit. A circuit earns no [repeat offender's](#repeat-offenders) ban (see below). |
| A solved challenge | clears its circuit only. Every Tor Browser sends the same User-Agent, so a clearance per /64 would clear them all. |
| `client.onion` | `true` |
| `client.country` | `T1`, Cloudflare's code for Tor: one rule covers Tor through Cloudflare and onion visitors |
| Network (`client.asn`, `client.hosting`, `client.feeds`, `client.greynoise`, `client.lookups`, `client.net_*`) | none. No list knows a circuit, the circuits share no network anyone was given, and no service is asked about one. |
| TCP SYN and round trips (`tcp.*`, `tls.rtt_ms`) | none: the connection is tor's. The visitor's HTTP/1.1 header order (`h1.*`) is read, since tor passes it on unchanged. |
| The kernel | never. nftables sees tor's packets, not circuits: no escalation, and `kernel.include_bans` leaves a circuit's ban out. |
| `X-Forwarded-For` from a visitor | ignored, even when a range of `trusted_proxies` holds the circuit (`fc00::/7` for a container network) |
| An MCP endpoint's `clients` | a circuit matches only an entry that names circuits (inside `fc00:dead:beef:4dad::/96`), never `fc00::/7` or a wider range |
| Your own rules on the address | `cidr("fc00::/7").containsIP(...)` in a policy, or `\|cidr` in Sigma, matches circuits too: add `!client.onion` where the range means your own network |

Why no repeat offender's ban: a circuit's reputation blocks it while it
lasts, a new circuit costs nothing, and bans of circuits would let anyone
fill the ban list.

### What onion services cannot do

**A new circuit is a new client.** Tor Browser makes one with *New Tor
circuit for this site*, and a script can make one for every connection. A
ban or a bad reputation costs such a client a new circuit and a new
challenge, no more.

Floods are a job for tor's defences first: the proof of work before a
circuit is built, the limits on introductions, and the cap on streams per
circuit. Swarms still see a scraper's circuits together on the host
(`swarm.*`): they look alike.

**Rules about countries.** `client.country == "T1"` matches onion visitors,
so the `tor-exit` example in [Countries](#countries-geoip) would score them
too: add `&& !client.onion` there. A rule that only lets some countries in
keeps them out unless it adds `|| client.onion`.

**HTTPS on the onion address.** The onion service already encrypts and
authenticates the connection end to end, and `listen.onion` speaks plain
HTTP. A certificate for a `.onion` name is not served there.

> [!TIP]
> Your clear-web site can point to the onion one with the `Onion-Location`
> header. Tor Browser then offers to switch. Have the upstream, or a proxy
> in front of tempeh, send it.

### When tor is set up wrong

tempeh closes every connection to `listen.onion` without a PROXY header
naming a circuit. That happens when tor runs without
`HiddenServiceExportCircuitID haproxy`, or when anyone else reaches the
port: whoever does can pose as a circuit at most, which earns nothing.

tempeh logs such a connection at most once a minute (*onion connection
closed*) and counts every one in `tempeh_onion_refused_total`.

---

## How a decision is made

```mermaid
flowchart LR
    Client([client]) -->|TLS / HTTP| Who
    subgraph T [tempeh]
        direction TB
        Who["JA4 capture → identity & classification → counters"]
        Decide["bans → policies (CEL) + Sigma → score → action"]
        After["response-phase rules → reputation → event log"]
        Who --> Decide --> After
    end
    Decide -->|allow · tarpit| Proxy[nginx] --> Services[(your services)]
    Ctl["tempeh ctl"] -->|admin API :9000| T
    After --> Log[("events.jsonl<br/>SIEM · simulate")]
```

Every request goes through the same six steps.

**1. Identity.** tempeh resolves the client IP. `X-Forwarded-For` is only
honoured from `trusted_proxies`, walking the header from the right. tempeh
parses the TLS ClientHello (JA4, ALPN, GREASE, SNI) and classifies the
User-Agent as one of:

`browser`, `search_engine`, `ai_crawler`, `ai_assistant`, `ai_agent`, `seo`,
`monitoring`, `scanner`, `tool`, `unknown`

Bot claims are checked against the operators' published address lists, with
forward-confirmed reverse DNS, and Web Bot Auth signatures
(`client.bot_verified`; see [AI bots and agents](#ai-bots-and-agents)).
Naming a crawler does not exempt a browser-style User-Agent from the
consistency checks unless the claim was verified. A tool or scanner token
always outranks a crawler name.

**2. Behaviour.** Per-client counters cover the last minute: requests,
4xx/5xx, 404s, distinct paths, plus a *penalty* (reputation) with a
half-life. IPv6 clients are tracked per /64. Memory is bounded
(`state.max_clients`).

**3. Bans.** These are explicit bans by IP, CIDR, JA4 or swarm, with an
optional expiry time. A banned client is blocked before any rule runs.

**4. Rules.** Every policy and Sigma rule is evaluated. Each one has an
action:

| Action | What happens |
| --- | --- |
| `allow` | trusted. It wins over everything else. |
| `block` | 403 |
| `tarpit` | the request is held for `tarpit.delay`, then forwarded (or blocked with `tarpit.then: block`) |
| `challenge` | a browser has to solve a proof of work first; a client that solved one recently passes. See [Challenges](#challenges). |
| `labyrinth` | a crawler gets generated pages instead of the upstream's. An explicit block wins over it; it wins over a block by score. See [Labyrinth](#labyrinth). |
| `score` | adds points (the default) |

The total score plus the client's reputation is compared with
`thresholds.challenge` (off by default), `thresholds.tarpit` (50) and
`thresholds.block` (80).

**5. Response phase.** Rules that need the upstream status (e.g. "a webshell
URL answered 200") run after the response. They cannot stop that request,
but they add their score to the client's reputation, so its next requests
are judged more harshly. Each blocked request also adds
`state.block_penalty`.

**6. Event.** The request, the client state, the decision and every matched
rule are recorded in memory (for the API) and in `events.jsonl`.
`Authorization`-type headers are redacted, and only cookie names are kept.

Shadow-mode rules are evaluated and recorded (`shadow_action`) but never
change what happens. To see what they would have done, run
`tempeh ctl events -action shadow`.

### Repeat offenders

A client whose reputation reaches `state.offender_bans.penalty` is banned,
for longer every time it comes back to it:

```yaml
state:
  offender_bans:
    penalty: 300      # the reputation that bans; 0: off
    first: 10m        # the first ban
    max: 24h          # twice as long each time, up to this (at most 30 days)
    forget: 168h      # clear of trouble this long after its last ban: it starts over
    max_active: 5000  # repeat offenders banned at once, on every worker together
    per_minute: 60    # new bans a worker makes a minute
```

**Twice as long each time.** The first ban lasts `first`, the next twice
that, then four times, up to `max`: 10 min, 20 min, 40 min, … 24 h.

A ban earns no penalty, and the reputation fades while it lasts, so the next
ban comes only when the client misbehaves again after this one. A client
that keeps clear of trouble for `forget` after its last ban ends starts over
at `first`.

**An ordinary ban.** It is the address (an IPv6 client's /64), with a reason
such as `repeat offender: ban 3 in a row, reputation 312 >= 300`. It shows
under *Bans* and in `tempeh ctl bans`, is refused before any rule runs, and
expires on its own.

It holds in tempeh, so behind a CDN too, and reaches the kernel through
`kernel.include_bans` for clients that connect directly. The trace of the
request that earned it says so (`state.offender_ban`), the audit log has it,
and an Apprise `escalation` alert goes out.

**Lifting it** on the dashboard or with `ctl unban`, or forgiving the client
(`ctl forgive`), lets it start over: its count and its reputation are
cleared, or its next request would ban it again, for longer. Forgiving
leaves bans an operator made.

**Never banned:** private ranges (`kernel.never_escalate`, where load
balancers live), `trusted_proxies` and verified crawlers, as for the kernel.

**Not from another site's page.** A page anywhere can make its visitors'
browsers ask for blocked URLs of your site: an image, a frame, a form, a
fetch. Each is refused, but a browser's request another site made
(`Sec-Fetch-Site: cross-site` or `same-site`, from a client that looks
like a browser) builds reputation only to just below the block
threshold: never a ban, a kernel drop, or a penalty for its network or
swarm. Otherwise a dozen `<img>` tags would ban each visitor and
everyone behind the visitor's address. A scanner that sends these headers
is still refused by every rule it meets; it only builds no reputation
(above the block threshold) and earns no ban.

Such requests also count apart from the client's own: `client.rate_1m`,
`not_found_1m`, `distinct_paths_1m` and the others leave them out when the
client's own requests are judged, and hold everything when a cross-site
one is. A page that fires requests in the background (more than `flood`
allows) gets those refused, while its visitor's own page views go on; a
`Retry-After` such a request gets makes only cross-site requests early.

**Not for its own reputation.** A request blocked only because of what
the client earned before (no rule refused it, its own score is below the
block threshold) earns nothing more: the client's ordinary requests do
not keep its reputation up while it fades.

**Kept** in `offenders.json` next to `state.bans_file`, or in Redis with
several workers; read at startup.

> [!WARNING]
> Behind a carrier's NAT (CGNAT) or an office gateway many people share one
> address, and a ban holds for all of them. That is why `max` is a day, not
> a week; raise it where addresses are people's own.

<details>
<summary>Bounded: limits on the number of bans</summary>

An attacker with many addresses (an IPv6 /48 holds 65,536 /64s) must not be
able to make bans without end: every new ban rewrites `bans.json`, or reads
the bans from Redis, whole.

Past `max_active` bans in effect, or `per_minute` new ones on a worker, a
client that reaches the penalty is not banned. Its reputation goes on
blocking it while it lasts; what it loses is only the longer ban next time.
tempeh says so in its log at most once a minute and counts it in
`tempeh_offender_bans_skipped_total`.

Bans altogether, an operator's included, stop at 50,000 (`POST /v1/bans`
answers 409): ban a range in place of its addresses. Looking a request up
costs the same however many there are, and expired bans leave the file
within half a minute.

</details>

---

## Policies (CEL)

Policies live in `policies/*.yaml` and are written in
[CEL](https://cel.dev), Google's expression language (also used by
Kubernetes). Expressions are type-checked when loaded, and each one has a
cost limit per request; a request past it counts as matched by a rule
that decides ([Fail-open](#fail-open)).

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

### Policy rule keys

| Key | What it does | Default |
| --- | --- | --- |
| `id` | the rule's name; unique across all policy files | required |
| `title` | shown in the dashboard and the trace (`description` stands in without one) | |
| `when` | the CEL condition; must be a boolean | required |
| `action` | `allow`, `block`, `tarpit`, `challenge`, `labyrinth` or `score` ([what they do](#how-a-decision-is-made)) | `score` |
| `score` | points added when it matches; may be negative | 0 |
| `mode` | `enforce`, `shadow` or `off` | `enforce` |
| `phase` | `request`, or `response` for rules on `resp.status` (these cannot `allow`) | `request` |
| `tags` | a list of labels | |
| `rate` | match only past a count ([below](#counting-with-rate)) | |
| `report` | what to tell AbuseIPDB a block by it was, such as `[web_app_attack]` ([Reports to AbuseIPDB](#reports-to-abuseipdb)) | |

A file that fails to load reports every broken rule, and the others still
load. A rule whose `id` is used by another is refused.

### Policy variables

| Variable | Fields |
|---|---|
| `req` | `id`, `ip`, `method`, `scheme`, `host` (the raw header), `host_normalized` (lowercase, without port and trailing dot), `path` (raw), `path_normalized` (decoded, `//`, `./`, `../` resolved; use this for path checks), `path_decoded`, `query`, `query_decoded`, `uri`, `proto`, `ua`, `headers` (map, lowercase names), `header_names` |
| `req`, set by tempeh | `robots` (`allow`, `disallow` or `""`; see [AI bots and agents](#ai-bots-and-agents)), `labyrinth` (a link of the [labyrinth](#labyrinth) followed), `route`, `cost` (see [Costs](#costs)), `backend` (the route that took it; see [Routes and backends](#routes-and-backends)), `bad_base64` (list of where Base64 has impossible padding: `path`, `query:<name>`, `cookie:<name>`, `header:<name>`) |
| `client`: who | `ip`, `category`, `ua_family`, `bot`, `bot_verified`, `verified_by`, `verifiable`, `operator`, `ai_purpose`, `signature_agent`, `operator_rate_1m`, `claims_browser`, `bot_score` (0 to 100; see [Bot management](#bot-management)) |
| `client`: signals | `ua_tls_mismatch`, `browser_gaps` (list; see [Client signals](#client-signals)), `ua_os_mismatch`, `ua_h2_mismatch`, `rtt_gap_ms`, `returning` (see [Swarms](#swarms)), `header_hash` |
| `client`: where from | `country` (see [Countries](#countries-geoip); `""` without), `asn`, `as_org`, `hosting`, `feeds` (list; see [Address lists](#address-lists)), `greynoise` and `lookups` (maps, see below), `onion` (a visitor of the [onion service](#onion-services-tor)) |
| `client`: last minute | `rate_1m`, `errors_1m`, `not_found_1m`, `distinct_paths_1m`, `cost_1m`, `early_retries_1m`, `penalty` |
| `client`: network | `net`, `net_rate_1m`, `net_clients_1m`, `net_alike_rate_1m`, `net_alike_clients_1m`, `net_penalty` (see [Swarms](#swarms)) |
| `tls` | `present`, `ja4`, `version`, `sni`, `alpn`, `grease`, `cipher_count`, `rtt_ms` |
| `tcp` | `present`, `fingerprint`, `os` (`linux`, `windows`, `darwin` or `""`), `ttl`, `hops`, `mss`, `rtt_ms` (Linux, TCP accepted by tempeh; see [Client signals](#client-signals)) |
| `h2` | `present`, `fingerprint`, `settings`, `window_update`, `priorities`, `pseudo_order` (`m,a,s,p`), `header_order` (list) (HTTP/2 with TLS terminated by tempeh; see [Client signals](#client-signals)) |
| `h1` | `present`, `fingerprint`, `header_order` (list, as sent), `host_first` (HTTP/1.1 from the client itself, not through a trusted proxy; see [Client signals](#client-signals)) |
| `resp` | `status` (response phase only, otherwise 0) |
| `swarm` | `id`, `rate_1m`, `ips_1m`, `uris_1m`, `per_ip`, `spread`, `cookieless`, `refererless`, `cleared`, `returning`, `blocked`, `penalty`, `cost_1m` (see [Swarms](#swarms)) |
| `mcp` | `endpoint`, `name`, `kind`, `method`, `methods`, `tools`, `resources`, `prompts`, `batch`, `valid`, `session`, `protocol_version`, `rate_1m` (see [MCP servers](#mcp-servers)) |
| `api` | `checked`, `name`, `operation`, `unknown`, `violations` (list), `body_unchecked` (see [APIs (OpenAPI)](#apis-openapi)) |
| `login` | `attempt`, `endpoint`, `account`, and counts of attempts and failures per client, account, swarm and overall (see [Logins](#logins)) |
| `body` | `type`, `length`, `fields`, `field_count`, `files`, `depth`, `part_headers`, `complete` (see below) |

`client.greynoise` is a map: `known`, `seen`, `classification` (`benign`,
`malicious`, `unknown` or `""`), `noise`, `riot` and `name` (see
[GreyNoise](#greynoise)).

`client.lookups` holds a map per service with a lookup, such as
`client.lookups.abuseipdb.score`: its fields, `known` and `found` (see
[Lookups](#lookups)).

`body.type` is `form`, `multipart`, `json`, `xml`, `text`, `other`, or `""`
without a body. `body.length` is -1 without Content-Length. `body.fields`
holds form field names, JSON keys or XML elements, the first 32. Rules see
the first `limits.buffer_body` bytes (64 KiB); see
[Request bodies](#request-bodies).

**Base64 padding.** `req.bad_base64` names the path, query values, cookies
and headers that hold Base64 (16 characters or more) with more than two
`=`, or with `=` that leave the length short of a multiple of four. No
encoder writes that; Java's AVX-512 decoder overflows on it
(CVE-2026-114938, Java4Shell), and the default rule `base64-bad-padding`
blocks it. Body values are not checked: patch, or run Java with
`-XX:-UseBASE64Intrinsics`.

**Networks and lists.** `client.asn`, `client.as_org` and `client.hosting`
come from `geoip.asn_database`, and `client.feeds` names the
[address lists](#address-lists) a client is on. `client.hosting` is a short
list of clouds and hosts: a hint, not a verdict.

**Hosts in rules.** Use `req.host_normalized`, not `req.host`. `req.host` is
the raw header, and a proxy behind tempeh serves `SHOP.example.com:443` like
`shop.example.com`, so a rule comparing `req.host` can be walked around.

**A bonus.** `score` can be negative, to make up for points elsewhere, as
for `client.country in ["DE", "AT", "CH"]`. It lowers the score only: a rule
with `action: block` blocks anyway.

### Counting with rate

`rate` makes a rule match only past a limit, so `when` says what to count
and the action what to do about too many:

```yaml
- id: limit-login
  when: req.method == "POST" && req.path_normalized == "/login"
  rate: {limit: 10, window: 1m}   # by: per client, or any CEL, as req.path
  action: block
```

| Key | What it does | Default |
| --- | --- | --- |
| `limit` | matches past this many, at least 1 | required |
| `window` | over this long, 1s to 24h | `1m` |
| `by` | a CEL expression to count per, such as `req.path` or `client.ip + req.host_normalized` | the client: its IPv4 address, IPv6 /64 or Tor circuit |

Shadow mode and rule tests work as ever. Counts are per worker, and a load
balancer that keeps a client on one worker makes that per client. A rule
counts up to 100 000 keys; one dropped early counts from zero again.

### CEL functions

Available extensions:

- strings (`lowerAscii`, `split`, …);
- regex `matches` (RE2 syntax);
- lists and sets;
- network: `cidr("10.0.0.0/8").containsIP(req.ip)`.

---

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

### How detection rules become inline rules

Sigma was written for alerting on logs, so tempeh adapts it.

**`level` becomes a score:** informational 0, low 10, medium 30, high 60,
critical 90 (`sigma.level_scores`). A single high-level match tarpits;
combined with other signals it blocks.

**`status` decides the mode:** `stable` and `test` are enforced,
`experimental` runs in shadow mode (`sigma.enforce_statuses`).

**Per-rule overrides** work by rule id and set `mode`, `action` or `score`:

```yaml
sigma:
  overrides:
    5513deaf-f49a-46c2-a6c8-3f111b5cb453: {action: block}
    19aa4f58-94ca-45ff-bc34-92e533c0994a: {mode: shadow}
```

**The response status in conditions.** Many rules exclude failed attempts
(`not sc-status: 404`). Inline, the status is not known yet, so a negated
status filter is treated as not matching: the attempt is caught before it
reaches your app. A positive status condition (`sc-status: 200`) defers the
rule to the response phase.

**Encoding.** Every field is matched in its raw form and its percent-decoded
forms, decoded once and twice, so `%252e%252e%252f` is caught by rules
written for `../`.

<details>
<summary>Only what can match is evaluated</summary>

For each rule tempeh works out which literals a request must contain for it
to match at all: the strings of `contains`, `startswith`, `endswith` and
equal values, the longest part of a wildcard, a literal every match of a
regex has.

One Aho–Corasick pass per field and request finds those of every rule at
once, and a rule none of whose literals is there is false without being
evaluated.

Nothing changes in what matches. Nothing is taken from under a `not`, a
field not known yet (the status before the response) has every literal, and
a rule without such a literal is always evaluated. A test and a fuzz target
compare every rule with and without it.

With the SigmaHQ rules, 144 of 149 rules have such literals, and an everyday
request evaluates a handful of them.

</details>

### Fields and modifiers

`sigma.field_map` maps more fields, e.g. `"header:x-api-client"` for a
header of your own.

| Sigma | Request |
|---|---|
| `cs-method` | method |
| `cs-uri-stem`, `c-uri-stem` | path |
| `cs-uri-query`, `cs-uri` | path + query (SigmaHQ rules often put path fragments into `cs-uri-query`) |
| `c-uri-query` | query |
| `c-uri` | full URL |
| `c-uri-extension` | file extension |
| `cs-host`, `r-dns` | Host |
| `c-useragent`, `cs-user-agent`, `cs-useragent`, `cs(user-agent)` | User-Agent |
| `cs-referer`, `cs-cookie`, `cs-content-type` (also `cs(referer)`, `cs(cookie)`) | headers |
| `cs-username` | Basic auth user |
| `cs-version` | protocol |
| `sc-status` | response status |
| `c-ip`, `src_ip` | client IP |
| `ja4`, `tls.sni`, `client.category`, `client.family`, `client.bot`, `client.operator`, `client.ai_purpose`, `client.verified_by` | tempeh's own fields |
| `body.type`, `body.field`, `body.field_count`, `body.files`, `body.depth` | the request body (see [Request bodies](#request-bodies)) |
| `mcp.method`, `mcp.tool`, `mcp.resource` | an MCP request (see [MCP servers](#mcp-servers)) |
| keywords (plain lists) | the request line, User-Agent, Referer and Host |

**Supported:**

- modifiers: `contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`,
  `s`), `cidr`, `base64`, `base64offset`, `exists`, `cased`, `gt`/`gte`/`lt`/`lte`;
- wildcards `*` and `?`, with escaping;
- `null` values;
- conditions `and`/`or`/`not`, parentheses, `1 of`, `all of`, `N of`, `them`;
- correlation rules (below).

**Not supported yet:**

- the legacy `| count()` aggregation;
- correlation `aliases` (a group-by field named differently per rule);
- Windows-specific modifiers (`windash`, `wide`);
- regex features RE2 lacks (lookarounds, backreferences).

`tempeh sigma lint` reports every rule that hits one of these.

### Correlation rules

A single request rarely gives an attack away; ten of them from one client
in a minute do. Sigma's correlation rules count what other rules matched,
per group of requests over a timespan.

tempeh runs them inline: the count includes the request being decided, so
the correlation acts on the request that crosses the line.

```yaml
title: WordPress login
name: wp_login            # what correlations refer to it by (or its id)
level: low
logsource: {category: webserver}
detection:
  sel: {cs-method: POST, cs-uri-stem|endswith: /wp-login.php}
  condition: sel
---
title: WordPress login flood
id: 6f1c2d4e-0000-4000-8000-000000000001
level: high
correlation:
  type: event_count
  rules: [wp_login]
  group-by: [c-ip]
  timespan: 1m
  condition: {gte: 10}
```

| Type | Matches when |
| --- | --- |
| `event_count` | the rules matched often enough |
| `value_count` | there are enough distinct values of `condition.field` among the matches, such as paths a client probed |
| `temporal` | every rule listed matched |
| `temporal_ordered` | every rule listed matched, in the order listed, such as recon then exploit |

A temporal rule needs no condition: all of them.

**Groups.** `group-by` takes any field Sigma rules can use; none means one
count for everything. `c-ip` counts an IPv6 client per /64, so a client
rotating its address within it stays one group (and see
[networks](#swarms) for wider rotation).

**The rules counted** stay quiet unless the correlation says
`generate: true`. Sigma's default is `false`, and then they score nothing
themselves but still show in the trace.

They are found by `name` or `id`, in any file of any layer. A correlation
whose rules are missing is reported by `tempeh check` and
`tempeh sigma lint`, and never matches.

**The response status.** A counted rule that needs the status defers the
correlation to the response phase, which counts the request then. Like
other response-phase matches, it can't block that request but weighs on the
client's next ones.

**Where the counts live.** In memory, in buckets that together span
`timespan` (at most 7 days), for up to 100 000 groups per rule. A reload
that keeps the rule keeps its counts.

With `cluster.redis`, every worker adds the others' counts to its own,
within `cluster.sync` (1 s): ten attempts spread over three workers are ten.
Without it, each worker counts its share.

The rule tester and `sigma test` judge one rule alone, without the rules it
counts, so a correlation never matches there.

### Adding rules at runtime

There are two ways to add rules without a restart.

**1. Upload through the API.** This works without access to the
container's filesystem:

```sh
tempeh ctl sigma test my-rule.yml     # what would it match in recent traffic? (nothing is loaded)
tempeh ctl sigma test my-rule.yml -since 7d   # ... in the event logs of every worker, up to a week
cat my-rule.yml | tempeh ctl sigma add -      # "-" reads the rule from stdin (docker exec -T)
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
  `-mode keep` keeps the mode of the upload it replaces, the same id
  uploaded before; a new one starts in shadow.

**Testing first.** The dashboard's *Test a rule* does the same as
`sigma test`, for Sigma and CEL rules, and also takes a raw request pasted
in, such as an advisory's proof of concept. See
[Built-in dashboard](#built-in-dashboard).

**2. Drop files into a rules directory.** With `watch_rules: 10s`, tempeh
polls the policy, Sigma and config files and reloads when one changes.
`tempeh ctl reload` and `SIGHUP` reload immediately.

### Address lists

Lists of addresses others keep, such as the Tor exits or Spamhaus DROP, for
rules to ask about. A list decides nothing by itself: `client.feeds` names
the lists a client is on, and a rule says what that means.

```yaml
feeds:
  every: 6h          # how often each list is fetched; needs a restart
  lists:             # taken up on reload
    - {preset: tor/tor}                       # a list a service offers (Integrations)
    - {preset: spamhaus/spamhaus-drop}
    - {preset: abusech/threatfox}             # needs abuse.ch's key
    - {name: mine, file: /data/my-list.txt}
    - {name: theirs, url: "https://lists.example.com/bad.csv", format: csv, column: ip}
```

```yaml
# policies/lists.yaml
rules:
  - id: spamhaus-drop
    title: On Spamhaus DROP (hijacked or criminal networks)
    when: '"spamhaus-drop" in client.feeds || "spamhaus-drop-v6" in client.feeds'
    action: block
    mode: shadow     # see what it would do first
  - id: tor-challenge
    title: A Tor exit
    when: '"tor" in client.feeds'
    action: challenge
    mode: shadow
```

**Presets.** `preset: <service>/<list>` takes a list a service's
[definition](#integrations) offers: its address, key and format come from
there at every load, so a definition that changes brings its lists along.
The name defaults to the list's (`tor`, `threatfox`); what a list sets
itself wins over the preset.

| Service | Lists | Key |
| --- | --- | --- |
| Tor Project | `tor` | |
| Spamhaus | `spamhaus-drop`, `spamhaus-drop-v6` | |
| abuse.ch | `threatfox`, `urlhaus`, `feodo` | free, for the first two |
| IPsum | `ipsum` (on 3 lists or more) | |
| FireHOL | `firehol-level2`, `firehol-level3` | |
| CINS Army | `cins` | |
| blocklist.de | `blocklist-de-apache`, `blocklist-de-bots` | |
| Emerging Threats | `et-compromised` | |
| GreyNoise | `greynoise` (GreyNoise Block) | your list's link |
| CrowdSec | `crowdsec` (Raw IP List) | your list's link |

Third parties' lists name shared addresses too: VPN exits, carrier-grade
NAT, a home router behind which one device is infected. Let them score or
challenge rather than block, and start in shadow. ThreatFox holds mostly
servers malware talks to, seldom clients.

**On the dashboard,** *configure* → *integrations* lists each list with its
state, its entries, when it was fetched and where from. The state is
*loaded*, *stale* (the last download failed and the last good copy stays)
or *failed* (there is none).

Admins add a list there from a preset, with what to know about it (what it
holds, its license, a key it needs), or from their own URL, and remove one.
The change goes into tempeh.yaml where tempeh may
[write it](#written-into-tempehyaml), as the preset, and the list is
fetched at once. A list on disk (`file`) is set in tempeh.yaml: the
dashboard does not name files on the server for tempeh to read.

**What a list may be.** It comes over `https://` (or from a `file`): one
address or range a line, with `#` or `;` comments, as Spamhaus, FireHOL and
the Tor project write them, or lines of JSON with a `cidr`.

Other lists say how to read them. `format: csv` takes the `column` named
in a header (also one in a `#` comment, as abuse.ch writes it) or by its
number from 1. `format: json` takes a field of an array of objects (`a.b`
for one inside), or of the array under `items`. `where` keeps the rows
whose columns hold certain values (`{ioc_type: "ip:port"}`). A value may be
an address, a range, an address with a port, or a URL whose host is an
address; a domain is skipped.

A list that names a range wider than /8 (IPv6 /16), or shrinks below half,
is refused and the last good copy stays: a compromised source can't put
everyone on it. A small list (under 100 entries) may shrink, and one of
nothing but comments, a header without rows or an empty array is an empty
list: Feodo Tracker's empties when its servers go. tempeh connects to no list on loopback (tempeh itself),
link-local or cloud metadata addresses, as for routes added on the
dashboard.

**Lists that need a key.** `key: <service>` fetches a list with that
service's key, in its header or, where the definition says so, in the
URL's path (`{key}`, as abuse.ch takes it). Neither the URL nor tempeh.yaml
holds the key. A new key fetches the service's lists again at once.

The key goes to its definition's hosts only. Refused are: a list with the
key elsewhere, a redirect that would carry it to another host, a URL with
`key=` in it, `{key}` outside the path (not in the host either, where it
would go to DNS), and a host that is not plain ASCII (its IDNA form would
be another name). No error, log line or status shows the key.

**Service keys.** *configure* → *integrations* → *service keys* (admins)
sets each service's key, kept as a secret as the
[alerts'](#alerts-apprise) are: never shown again, never in tempeh.yaml.
Its variable wins: `TEMPEH_`, the service's id in upper case with `-` as
`_`, and `_KEY` (`TEMPEH_ABUSECH_KEY`, `TEMPEH_GREYNOISE_KEY`). The API behind it is `GET /api/services` and
`PUT /api/services/{id}/key`.

**Links with a token of their own.** A link that signs itself in is a
secret: one with a user and password, a query such as `?token=`, or a path
segment after `token`, as GreyNoise's token links have. Such a link is
fetched as it is, with no key.

Added on the dashboard, it is kept as a secret (in the data directory, as
the [alerts'](#alerts-apprise) are, shared through Redis). tempeh.yaml, the
audit log and the dashboard see it without the token
(`.../blocklists/token/…`), with `url_secret: true` beside it. Set by hand
in tempeh.yaml, a link with its token stays there; the dashboard still
shows it without the token.

**A reload** takes changes to `lists` up in place. A list that stays the
same keeps what it holds, a new one or one with another address is fetched
at once, and a removed one names no client from that moment. The last good
copy of each is kept in `feeds/` in the data directory, so the lists work
from the first request after a restart.

**Status.** *system* → *status* shows each list with a dot among the rules
and lists, and `GET /api/feeds` (dashboard) lists them with the address,
without credentials and query.

### Integrations

A service tempeh asks about clients is a definition file, not code: who it
is, the key it takes and where that key may go, the lists it offers, and
what it answers about one address ([Lookups](#lookups)).
tempeh ships the services above; `integrations.dir` adds yours, or
replaces a built-in one by its id. A new list or service then needs no new
tempeh.

```yaml
integrations:
  dir: /etc/tempeh/integrations   # *.yaml; taken up on reload
```

```yaml
# /etc/tempeh/integrations/mine.yaml
id: mine
title: My provider
site: https://provider.example.com
license: free for your own sites
key:
  header: X-Api-Key        # or in_path: true, for {key} in the URL's path
  hosts: [provider.example.com]
  get: https://provider.example.com/account
lists:
  - name: mine-bad
    title: Addresses that attacked us
    url: https://lists.provider.example.com/bad.csv
    keyed: true
    format: csv
    column: ip
    where: {confidence: high}
    note: what people should know before they take it
```

`preset: mine/mine-bad` in `feeds.lists` takes it, and *service keys* on
the dashboard takes its key (or `TEMPEH_MINE_KEY`). A list of each
account's own (GreyNoise Block, CrowdSec) has `own: true` and the hosts its
link may be on (`hosts`, or the key's with `keyed`).

**What tempeh enforces itself,** whatever a definition says:

- lists over `https://` only, and a key to the definition's hosts only, never
  in a query;
- a link of one's own on its hosts only, redirects included, and no
  `Referer` to the next host;
- every check a list gets anyway (ranges, size, shrinking, no loopback or
  metadata addresses).

A file of one's own names no `secret` or `env` for its key: tempeh names
them after the id (`intel.<id>.key`, `TEMPEH_<ID>_KEY`), so a definition can
claim no other credential, such as another service's key or the admin
token. A file that replaces a built-in service keeps its key's name, and
sends it to that service's hosts or fewer, never to others.

A definition with an unknown field, or one that breaks a rule, stops tempeh
from starting. On reload, the whole configuration stays as it was until the
file is fixed, and changes the dashboard writes into tempeh.yaml are refused
meanwhile: each is checked against the whole configuration.

### GreyNoise

[GreyNoise](https://www.greynoise.io) watches who scans and attacks the
internet at large. tempeh can ask it about the clients it finds suspicious,
and rules see the answer as `client.greynoise`:

```yaml
greynoise:
  enabled: true
  daily_limit: 100   # lookups a day, all workers together with cluster.redis
  min_score: 30      # also a client let through with this score; 0: only those tempeh acted on
  cache: 24h         # how long an answer is kept
```

```yaml
# policies/default.yaml ships this, in shadow mode
- id: greynoise-malicious
  title: GreyNoise saw this address attack the internet
  when: client.greynoise.classification == "malicious"
  score: 30
  mode: shadow
```

**Never on a request's path.** A client is queued when tempeh blocked,
challenged or tarpitted it (or a shadow rule would have blocked it), or when
it scored `min_score`. A worker looks it up in the background, the most
suspicious first, at most once a second, and keeps the answer for `cache`.
A full queue keeps the most suspicious clients; one that waited an hour went
quiet and is dropped.

**Only where the answer can matter.** No lookup goes to a client that is
banned, blocked outright by an enforced rule (not by its score), on a list
named `greynoise…` (your [GreyNoise Block](#address-lists) list already says
so), or a bot whose identity was confirmed. The dashboard counts them as
*spared*. Nor does one go to a host under a [bypass](#bypass-and-under-attack), to a
trusted proxy's own address, or for a challenge that only
[under attack](#bypass-and-under-attack) set; these are not counted.

The client's next request carries the answer. The decision's page shows it
with a link to the address's page on GreyNoise, and its trace prints it.

**What rules see.** `client.greynoise.known` is false until the address was
looked up. Then:

| Field | Means |
| --- | --- |
| `seen` | GreyNoise knows the address |
| `noise` | it scans the internet |
| `riot` | it is a common business service (a CDN, a cloud's crawler) |
| `classification` | `benign`, `malicious` or `unknown` |
| `name` | who it is, as GreyNoise says (Shodan.io) |

It is a third party's word: the shipped rule only scores, and starts in
shadow.

**Which addresses.** Public ones only: never a private, loopback,
carrier-grade NAT or link-local address, a Tor circuit or a pseudonym.
Otherwise clients' addresses do go to GreyNoise; that is what a lookup is.

> [!NOTE]
> With `privacy.addresses: pseudonymize` GreyNoise stays off whatever
> `enabled` says, and the dashboard says why: the lookups would send
> clients' addresses to a third party.

**The limit.** GreyNoise's free community API answers few lookups: 25 a
week without a key, 50 with a free one, and an address it never saw counts
too. Each answer says what the key has left and when that renews
(`X-RateLimit-*`). tempeh spreads what is left over the time until then, one
lookup per share, so a busy hour does not spend the week. With none left, or
after a 429, it stops until the renewal, and the dashboard says until when.

`daily_limit` is tempeh's own cap on top (midnight UTC to midnight). With
`cluster.redis` the answers, the counts and the pace are shared, so the
workers ask once between them.

**GreyNoise Block lists** are GreyNoise's paid plans: lists of addresses by
a query you define, rebuilt every hour. They go under
[Address lists](#address-lists), in either of the two ways GreyNoise offers
a list:

- its token link, which signs itself in and is kept as a secret
  (`{name: greynoise, url: ".../blocklists/token/…", url_secret: true}`);
  it needs no API key;
- its link for the key, fetched with the same key in a header
  (`{name: greynoise, url: ..., key: greynoise}`).

On the dashboard, *Address lists* → *GreyNoise Block* takes either and tells
them apart. `policies/default.yaml` ships `greynoise-block-list`, which
blocks a client on it, in shadow. A list sends no client's address, so it
works with pseudonyms too.

**The key** is set on the dashboard, where it is kept as a secret (as the
[alerts'](#alerts-apprise) are: in the data directory, never in tempeh.yaml,
never shown again), or with `TEMPEH_GREYNOISE_KEY`, which wins. It is sent
to GreyNoise only: the lookups go to `api.greynoise.io`, and a list with the
key to a `greynoise.io` address.

**On the dashboard,** *configure* → *integrations* → *GreyNoise* (admins)
turns it on and off, and takes the key, the limit, the score and how long to
keep an answer. *check an address now* asks about one at once (it counts
against the limit). *system* → *status* lists it with the day's lookups
among the rules and lists.

The API behind it is `GET`/`PUT /api/greynoise` and
`POST /api/greynoise/check`; a reload takes `greynoise` up.

**In your logs and the search.** A decision on a client it looked up ships
`greynoise`, `greynoise_noise`, `greynoise_riot` and `greynoise_name` (see
[Log shipping](#log-shipping-syslog-gelf-loki)). The decisions search takes
them, `greynoise:malicious`, also over older decisions in your log system.
Without GreyNoise there are no such fields, in the logs or among the
search's suggestions.

### Lookups

Besides GreyNoise, tempeh can ask other services about the clients it finds
suspicious. Each is off until you turn it on:

| Service | Key | Rules read |
| --- | --- | --- |
| [AbuseIPDB](https://www.abuseipdb.com) | free, required | `score`, `reports`, `usage`, `whitelisted` |
| [ipapi.is](https://ipapi.is) | free, required | `vpn`, `proxy`, `tor`, `datacenter`, `abuser` |
| [Shodan InternetDB](https://internetdb.shodan.io) | none | `tags`, `ports`, `vulns` |

```yaml
lookups:
  internetdb: {enabled: true}
  abuseipdb:
    enabled: true
    daily_limit: 100   # the default; AbuseIPDB's free plan allows 1000
    min_score: 30      # the default, as greynoise's
    cache: 24h         # the definition's, unless set
```

They work as GreyNoise does: never on a request's path, the most suspicious
clients first, only public addresses, and none where the answer changes
nothing. A client banned, blocked outright, a confirmed bot, or on one of
that service's own lists is spared. Each service paces itself by what its
answers say is left, and stops after a 429 until it renews.

**What rules see.** `client.lookups.<service>` is there for every service
with a lookup, all fields at zero until the address was looked up. `known`
then turns true, and `found` says whether the service knew the address:

```yaml
# policies/default.yaml ships both, score only, in shadow mode
- id: abuseipdb-reported
  when: >-
    "abuseipdb" in client.lookups
    && client.lookups.abuseipdb.score >= 75
    && !client.lookups.abuseipdb.whitelisted
  score: 30
  mode: shadow
- id: internetdb-compromised
  when: '"internetdb" in client.lookups && "compromised" in client.lookups.internetdb.tags'
  score: 20
  mode: shadow
```

The `in` guard keeps a rule from failing when a definition of your own
replaces the service without a lookup.

**The keys** go under *service keys* on the dashboard, or in
`TEMPEH_ABUSEIPDB_KEY` and `TEMPEH_IPAPI_KEY`. A service that requires one
stays off without it, and the dashboard says why. ipapi.is gets its key in
the POST body, never in the URL. With `privacy.addresses: pseudonymize` every
lookup stays off.

**A service of your own** is a `lookup:` block in its
[definition](#integrations). tempeh reads only the fields named, in the
types named, and cuts strings and lists to their limits:

```yaml
# /etc/tempeh/integrations/mine.yaml
lookup:
  url: https://provider.example.com/v1/ip/{ip}   # https; or method: POST with body: {q: "{ip}"}
  key: required        # or optional, or left out; sent as key: says
  cache: 24h
  page: https://provider.example.com/ip/{ip}     # linked for people, never fetched
  fields:
    - {name: risk, from: data.risk, type: int, min: 0, max: 100}
    - {name: tags, from: data.tags, type: list, max_items: 16}
```

An answer of 404 means nothing known (`not_found` takes others). An answer
with none of the fields is a failure and is not kept. The lookup goes out
over public addresses only, without a proxy, so a definition cannot point
it at your own network. The id `greynoise` takes no lookup block: GreyNoise
has its own.

A service with a lookup has an id of lowercase letters and digits,
starting with a letter, since its log fields are named after it. Its
fields may ship at most 4 KiB per decision, every text and list at its
limit (`max_len`, `max_items`); a definition that could ship more does not
load.

**On the dashboard,** *configure* → *integrations* (admins) lists each
service under *lookups*, and its page shows whether it is on, the day's
lookups, what the service has left, and the fields rules read.
*look suspicious clients up* turns it on or off, it takes the limits, and
*check an address now* asks at once. A service that needs a key stays off
until it has one, however the box is set. The box and the limits are
greyed out when tempeh does not write tempeh.yaml; the page says why (a
read-only file, `write_config: off`, see
[Written into tempeh.yaml](#written-into-tempehyaml)). AbuseIPDB's page
also holds the [reports](#reports-to-abuseipdb) to it. The API is `GET /api/lookups`,
`PUT /api/lookups/{id}` and `POST /api/lookups/{id}/check`. A reload takes
`lookups` up.

**In your logs and the search.** A decision on a client a service asked
about ships `lookup_<service>`, `found` or `not_found`, and for a found one
the fields, as `lookup_<service>_<field>` (see
[Log shipping](#log-shipping-syslog-gelf-loki)). The decisions search takes
them, `lookup_abuseipdb_score:>=75`, also over older decisions in your log
system. A client none asked has none of them, so `lookup_abuseipdb_score:0`
never finds one AbuseIPDB was not asked about, and `NOT
lookup_abuseipdb:found` finds those too. The decision's page shows each
answer, with a link to the address at the service, and `tempeh ctl why`
prints it. *system* → *status* lists each lookup turned on.

### Reports to AbuseIPDB

tempeh can tell [AbuseIPDB](https://www.abuseipdb.com) of the addresses it
blocked for an attack, so others see them coming. It is off until you turn
it on, and starts as a dry run:

```yaml
reports:
  abuseipdb:
    enabled: true
    dry_run: true        # the default: decide, check and count, send nothing
    daily_limit: 50      # the default; AbuseIPDB's free plan takes 1000
    cooldown: 24h        # one report per address in this time (15m at least)
    comment: ""          # plain text after the rule's title, such as a contact
    rules:               # what to report a rule's block as, over its own report:
      tag:attack.t1190: [web_app_attack, hacking]   # Sigma rules by their tags
      my-*: [web_app_attack]                         # rules by a pattern of ids
      sensitive-files: []                            # [] reports none
```

**What is reported.** Only a block by an enforced rule that says what the
attack was, with `report:` in the rule or under `rules` here (a rule id, a
pattern of ids, or `tag:` and a Sigma tag). Categories are AbuseIPDB's, by
name (`web_app_attack`, `sql_injection`, `brute_force`, `bad_web_bot`,
`hacking`, `port_scan`) or number. A rule's id here wins over a pattern or a
tag; of those that fit, a `[]` wins, else the longest pattern, then the
tags. Sigma rules score by default: one reports only where
`sigma.overrides` makes it block. `policies/default.yaml` names them for
`sensitive-files` and the two PHP2Shell rules, attacks no browser makes.
A block by its score alone, a shadow rule, a challenge, a response-phase
rule, or a rule that failed to evaluate (`fail_open: false` blocks then)
is not reported, nor what tempeh blocks of its own limits.

**What never is.** An address of `trusted_proxies` or
`kernel.never_escalate`, an onion circuit, a bot whose identity was
confirmed, and any request a browser sent (it carries `Sec-Fetch-Site`): a
page, a link from a mail or chat app, or an image on a forum can make a
victim's browser ask for `/.env`. Tools that attack send no such header;
one that fakes it is only not reported. Nor a block by a
rule that reads what others say of the client (`client.feeds`,
`client.greynoise`, `client.lookups`): AbuseIPDB does not take reports on
its own score, and a list's word is not tempeh's. Nothing goes out for a
host under a bypass, or with `privacy.addresses: pseudonymize`.

**The check first.** Before each report tempeh asks AbuseIPDB about the
address, through its [lookup](#lookups) (an answer kept, or a lookup that
counts against `lookups.abuseipdb.daily_limit`). An address AbuseIPDB knows
as benign, a CDN's, a mobile network's or a search engine's crawler is left
out: many clients share it, or it is not what tempeh took it for. A check
that fails, or an answer that cannot tell (no usage type), sends nothing.

**What a report says.** The categories, the time of the block, and the
rule's title with a fixed sentence: `Probing for secrets, backups and VCS
metadata: request blocked by a self-hosted web application gateway
(tempeh)`, then your `comment`. Nothing of the request goes along: a path,
query or header can hold what is nobody else's.

**The limits.** One report per address in `cooldown`, and `daily_limit` a
day (midnight UTC to midnight), shared between the workers with
`cluster.redis`. AbuseIPDB takes one report per address in 15 minutes; one
it already had counts as left out, not as a failure. After its 429 for the
day, tempeh stops until it says. With the day's reports used up, or reporting paused, a block
is not even checked, so no lookup is spent on it.

**The key** is AbuseIPDB's, the one its lookups take: under *service keys*
on the dashboard, or `TEMPEH_ABUSEIPDB_KEY`. Without it, reporting stays off
and the dashboard says why.

**On the dashboard,** *configure* → *integrations* → *AbuseIPDB*, under
its lookup (admins), turns it on, the dry run off, and sets the daily limit. It lists
the rules it reports and as what (a shadow rule is marked: reported once
enforced), shows what a report says, and the latest outcomes with why one
was left out. Each report, dry or sent, is also an app log line. The API is
`GET /api/reports` and `PUT /api/reports/abuseipdb`; a reload takes
`reports` up.

### Keeping the SigmaHQ rules current

The image contains the SigmaHQ rules of the day it was built, in
`rules/sigma/sigmahq`. They run in shadow mode until `sigma.sync` brings
them. The archive is not signed, and the build takes it as it is, so one
rule on SigmaHQ's master that day could otherwise block everyone in every
image built from it.

With `sigma.sync`, tempeh fetches new rules itself:

```yaml
sigma:
  sync:
    every: 6h            # 0: only on `tempeh ctl sigma sync`
    dir: /data/sigmahq   # shared by the workers
    new_rules: shadow    # or "rule": mode from the rule's status
```

```sh
tempeh ctl sigma sync    # check now, e.g. right after a new rule for a CVE was merged
tempeh ctl status        # "sigma sync: set 20261027T101500Z, 143 rules, checked ..., next ..."
```

`every` is at least `10m`, and `dir` must be set either way. `sigma.sync.url`
is the archive, SigmaHQ's master branch on GitHub by default; it must be
`https://`.

A rule the sync brings replaces the image's copy and runs in the mode its
status gives (or shadow, if new or changed, see below). The first sync
counts the image's copies as new even where they are unchanged, since
nobody chose them: with `new_rules: shadow` they stay in shadow.
`sigma.overrides` or `tempeh ctl rule <id> -mode enforce` enforces one
before that.

**One download for all workers.** Whichever worker is due first takes a lock
in `dir`, downloads the archive, and checks that the rules load. If none do,
or fewer than half as many as before, the current set stays. Otherwise it is
stored as a new set, and the file `dir/current` is switched over. The other
workers reload when that file changes.

**New and changed rules start in shadow mode.** A rule that was not loaded
before, or whose file changed, gets a shadow override
(`tempeh ctl rule <id> -mode enforce` enforces it). The archive is not
signed, so one changed line upstream could otherwise turn a rule that only
scored into one that blocks everyone.

A `sigma_sync` alert lists new, changed and removed rules. The first sync
after a new image also counts rules that changed since the image was built.

**Bounded.** `url` must be `https://`, and an archive that unpacks to more
than 1 GiB, or keeps more than 5000 rules or 64 MiB, is refused.

**Precedence.** A synced rule replaces the image's copy of the same id (its
`sigmahq` directory). Uploaded rules (`ctl sigma add`) win over both. A rule
SigmaHQ removed falls back to the image's copy, if there is one.

A downloaded rule with the id of a local rule (tempeh's own in
`rules/sigma/local`, or one of yours in `sigma.paths`) is left out, and the
sync and its alert name it. The archive is not signed, and a copy under a
local id would replace that rule, or remove it if deprecated.

**Unchanged is cheap.** A download with the same rules does not create a
new set. The set before stays on disk; older ones are removed.

> [!TIP]
> For a new vulnerability, SigmaHQ is often days behind. A rule of your own
> through `tempeh ctl sigma add` is active on every worker within a second.

**Changing any rule's mode.** `tempeh ctl rule <id> -mode enforce|shadow|off`
works for every rule, CEL policies and SigmaHQ rules included, without
editing files. `-mode default` removes the override.

Overrides are `rule_modes` in tempeh.yaml (`sqlmap-scanner: shadow`),
[written there](#written-into-tempehyaml) where tempeh may write its config
file, else kept in `state.rule_modes_file`. `check` and `simulate` read
both, and one in the data directory, made before tempeh wrote its file,
stands over the file's.

---

## Request bodies

tempeh checks the shape of every request body: its size, its fields and
files, how deep it nests and which names it uses. It reads the first
`limits.buffer_body` bytes (64 KiB) of a body before the rules run, and
inspects the rest while it streams to the upstream. Form
(`application/x-www-form-urlencoded`), multipart, JSON and XML bodies are
parsed as they go.

What is checked does not depend on the application behind tempeh, the HTTP
version (1.1 or 2), or whether the client sent a Content-Length.

```yaml
limits:
  body:
    mode: enforce               # shadow: record only; off: no inspection
    max_size: 100M              # the whole body; 0 (the default): no limit
    hosts:
      files.example.com: {max_files: 1000}
```

| Limit (`limits.body`) | Default | Against |
|---|---|---|
| `mode` | `enforce` | `shadow` records violations without blocking, `off` skips inspection |
| `max_size` | off | bodies larger than you accept, also chunked ones |
| `max_form_size` | 16 MiB | form data a backend keeps in memory: the whole urlencoded body, multipart values (not file contents) |
| `max_fields` | 5000 | forms with absurd numbers of fields (hash flooding, parser memory); file parts count too |
| `max_files` | 100 | multipart file parts, empty ones included |
| `max_depth` | 16 | `a[b][c]...` nesting in form field names |
| `max_part_headers` | 8 | header lines per multipart part, and 16 KiB per header block |
| `max_nesting` | 128 | deeply nested JSON and XML (parser recursion, stack exhaustion) |
| `allow_xml_dtd` | false | `<!DOCTYPE` and `<!ENTITY` in XML: XXE and entity expansion |
| `deny_fields` | `PHP_SESSION_UPLOAD_PROGRESS`, `__proto__` | names never accepted: form fields and their `[ ]` or `.` segments, JSON keys at any level, XML elements |

A limit set to 0 is off. `deny_fields` matches names without regard to
case, and replaces the list: keep `PHP_SESSION_UPLOAD_PROGRESS` in yours.

Against PHP2Shell (CVE-2026-109618, CVE-2026-109619), two default rules
go with it. `php-session-id-in-upload` blocks `PHPSESSID` sent as a part
of an upload, and `php-session-id-malformed` a `PHPSESSID` cookie or query
value PHP never issues (NUL, `%00`, more than 256 characters).

#### What a body violation does

A body is cut off, not just logged. A violation in the first 64 KiB blocks
the request before it is forwarded. Later in the stream, tempeh ends the
body with an error: the upstream request is aborted, and the client gets
403. Either way the upstream never receives the offending part. Behind a
proxy that buffers request bodies (nginx does by default), the application
never sees the request at all.

With `mode: shadow`, violations are recorded (`tempeh ctl events -action
shadow`) and nothing is blocked. A violation shows up as the rule
`limits.body.<limit>` in `tempeh ctl why`, the dashboard and the stats. The
request's body summary shows type, fields, nesting and whether it was
inspected to the end.

#### How bodies are parsed

tempeh parses bodies as leniently as the backend does:

- Multipart bodies are read the way PHP reads them: a boundary with or
  without CR, quoted parameters with backslash escapes, folded headers,
  parts after the closing boundary.
- JSON keys are matched decoded (`__proto__`).
- JSON and XML with NUL bytes (UTF-16, UTF-32) are refused
  (`json_encoding`, `xml_encoding`), because they could not be inspected.

<details>
<summary>Why UTF-16 bodies are refused</summary>

Jackson reads UTF-16 JSON without being told. A character such as `Ģ`
(`22 01` in UTF-16) would end a string early for a byte scanner and hide
every key after it.

</details>

#### Compressed request bodies

gzip and deflate bodies are decompressed for inspection, up to `max_size`
and at least 64 MiB. Express, for one, decompresses request bodies by
default. Other encodings of form, JSON or XML bodies are refused.

Brotli bodies of any type are blocked by the default rule
`brotli-request-body`. Browsers send none, and a crafted one overflows the
Brotli decoder in apps that decompress it (CVE-2026-111497, Broccoli2Shell:
Node.js, Bun, Envoy, Python).

A body that grows to more than 100 times its compressed size (past the
first MiB) is a decompression bomb and refused (`limits.body.compression`).
Forms, JSON and XML compress some 5 to 20 times.

#### Body limits per host

`limits.body.hosts` overrides any limit for a host or `*.domain`, for
example more files for a file-sharing app. An override starts from the
limits for all hosts and changes the keys it names. Limits take effect on
reload.

#### Rules on body fields

Rules see the body too: `body.*` in CEL, `body.field` and others in Sigma.
For example:

```yaml
# a rule of your own, uploaded with `tempeh ctl sigma add`
title: Sign-up that sets the admin flag (mass assignment)
id: signup-admin-flag
status: test
level: high
logsource: {product: tempeh}
detection:
  sel:
    cs-method: POST
    cs-uri-stem|endswith: /api/register
    body.field: [is_admin, isAdmin, role]
  condition: sel
```

Rules match field names, not values, and see the names in the first 64 KiB.
The limits above cover the whole body.

### Responses that leak a session

`limits.session_cookies` (default `[PHPSESSID]`) lists cookies that must hold
a session id. A response that sets one of them to anything else (other
characters than letters, digits, `,` and `-`, or more than 256) is
withheld:

- the client gets 502;
- the client's reputation reaches the block threshold;
- the audit log records it.

PHP2Shell (CVE-2026-109618/109619) leaks process memory exactly that way,
URL-encoded into `PHPSESSID`, which is what makes its code execution
reliable.

tempeh also removes `Alt-Svc` from upstream responses. The application
does not know the public endpoint, and an alternative service it announces
(HTTP/3 on another port, say) would take clients past tempeh.

---

## AI bots and agents

AI traffic comes in four kinds, and a site usually wants to treat them
differently:

| Kind | Category, `client.ai_purpose` | Examples |
| --- | --- | --- |
| Training crawlers | `ai_crawler`, `training` | GPTBot, ClaudeBot, CCBot, Bytespider, Meta-ExternalAgent |
| AI search indexers | `ai_assistant`, `search` | OAI-SearchBot, Claude-SearchBot, PerplexityBot, DuckAssistBot |
| Fetches a person asked for | `ai_assistant`, `user` | ChatGPT-User, Claude-User, Perplexity-User, MistralAI-User |
| Agents driving a browser | `ai_agent`, `agent` | ChatGPT agent (signs its requests) |

### How bot claims are verified

A name in the User-Agent is only a claim. tempeh checks it with what the
operator documents, and sets `client.bot_verified` and `client.verified_by`:

| `verified_by` | The check |
|---|---|
| `ip_ranges` | the address is in the list the operator publishes (OpenAI, Anthropic, Perplexity, Common Crawl, Google, Bing, Apple and DuckDuckGo) |
| `dns` | forward-confirmed reverse DNS, for the search engines that document it |
| `signature` | a [Web Bot Auth](#web-bot-auth-signatures) signature |

`verify_crawlers` (on by default) turns these checks on. The `bots` block
says how; it is read at startup:

```yaml
verify_crawlers: true
bots:
  ranges:
    refresh: 12h                   # at least 1h
    cache: /data/bot-ranges.json   # the last good lists, used until the first download
    # sources: replaces the built-in lists
    #   - {url: https://example.com/bots.json, bots: [ExampleBot]}
  web_bot_auth:
    max_age: 1h                    # longest signature lifetime accepted, 1m to 168h
```

tempeh downloads the address lists every `bots.ranges.refresh` (12 hours)
and keeps the last good copy in `bots.ranges.cache`. So a restart verifies
before the next download, and a failed download changes nothing. Prefixes
wider than /16 (IPv4) or /32 (IPv6) are dropped, so a broken list can't
vouch for half the internet. `bots.ranges.sources` replaces the built-in
lists; each entry needs an `https` `url` and the `bots` it lists.

### Web Bot Auth signatures

Web Bot Auth is HTTP message signatures (RFC 9421) with a `Signature-Agent`
header. This is how ChatGPT agent identifies itself; its User-Agent is
plain Chrome.

tempeh fetches the keys from `/.well-known/http-message-signatures-directory`
of the agents listed in `bots.web_bot_auth.agents`, and of no one else. The
agent a request names is attacker input, and fetching it would let anyone
make tempeh send requests. `agents` is keyed by `https` origin, each with a
`name`, an `operator` and a `purpose` (`agent`, `user`, `search` or
`training`). ChatGPT agent is in it by default.

A signature verifies only when:

- it is current: `created` and `expires` at most `max_age` apart (1 hour
  by default);
- it covers the host (`@authority` or `@target-uri`) and the agent;
- its nonce is new: a nonce is accepted once per worker, or once in the
  cluster with `cluster.redis`;
- the covered host is the name the client asked for in the TLS handshake,
  so a signature the agent made for another site can't be replayed here
  with that site in `Host`. Over tempeh's own TLS a request without that
  name is not verified;
- the host is one tempeh serves: listed in `hosts`, or, without it, named
  by a certificate tempeh serves.

> [!IMPORTANT]
> Behind a proxy that terminates TLS, set `hosts`, or no signature
> verifies: tempeh can't tell your sites from the one a captured signature
> was made for.

<details>
<summary>How long an agent's keys count</summary>

The keys are read again every hour. A key verifies only inside its
`nbf`..`exp`, checked when it is used, and only while its directory lists
it. A directory that answers without it, or with 404 or 410, ends it. One
that can't be reached keeps its keys for at most 24 hours.

</details>

### Default AI rules

`client.verifiable` says the claim could have been checked. A verifiable
claim that fails is someone borrowing the name. `client.operator` names the
company. `client.operator_rate_1m` counts a verified operator's requests to
the host across all its addresses: AI fetchers share addresses between many
users, so per-address counters say little about them.

The default policies:

| Rule | What | Mode |
| --- | --- | --- |
| `ai-bot-unverified` | a verifiable AI claim that fails gets a challenge; scripts get 403 | enforce |
| `ai-training-crawlers` | block training crawlers | shadow: decide, then enforce |
| `ai-operator-rate` | tarpit a verified operator above 120 requests a minute per host | shadow: tune, then enforce |

```yaml
  # Allow AI search and fetches for users on the docs site only
  - id: ai-only-on-docs
    when: >
      client.ai_purpose in ["search", "user", "agent"] && client.bot_verified
      && req.host != "docs.example.com"
    action: block
```

A verified AI fetcher still goes through every attack rule. ChatGPT-User and
agents fetch URLs that people (or prompt injections) chose, so being
verified is no reason to skip them.

### robots.txt, enforced

Crawlers say they honour robots.txt; tempeh checks. When a client claiming
to be a crawler or AI fetcher first asks for a host, tempeh reads that
host's `/robots.txt` from the upstream and keeps it for `robots.ttl` (10
minutes). Then it sets `req.robots` to `allow` or `disallow` for the bot the
client claims to be. Browsers are never checked.

```yaml
robots:
  enabled: true
  ttl: 10m                # how long a host's robots.txt is kept
  max_hosts: 1000
```

- **Matching** follows RFC 9309: the bot's own group, else `*`; `*` and `$`
  patterns; the longest rule wins, allow on a tie.
- **A file it can't read** never leads to a block. A 4xx means no rules; a
  5xx, a redirect or an error leaves `req.robots` unknown. Requests don't
  wait for the file: until it is in, `req.robots` is empty.
- **Bounds.** `ttl` is at least 1m. Files of up to `max_hosts` hosts are
  kept; past that, the one used least recently goes. Only hosts tempeh
  serves (`hosts`) start a fetch. The block is read at startup.

Two default rules use it:

| Rule | What | Mode |
| --- | --- | --- |
| `robots-txt-ignored` | block training and search crawlers where robots.txt says no | enforce |
| `robots-txt-ignored-other` | the same for search engines, SEO tools and fetches for a person | shadow |

> [!NOTE]
> Search engines keep robots.txt for up to a day, and OpenAI says
> ChatGPT-User may not follow it because a person asked: watch the second
> rule before you enforce it.

### AI bots on the dashboard

The dashboard's *AI bots and agents* lists them with their verification, in
three kinds:

| Kind | Means |
|---|---|
| **verified** | the check the operator documents passed |
| **not verified** | the operator documents a check (published ranges, DNS or a signature) and it failed |
| **unverifiable** | the operator publishes neither ranges nor a DNS name for it (Meta's crawlers, DuckAssistBot, Bytespider and others): the claim may be true |

*Not verified* is most likely someone else using the name: a scanner that
sends ClaudeBot's or GPTBot's User-Agent from its own addresses. Many names
with about the same count are usually one tool going through a list of AI
User-Agents.

A row shows those decisions (`?bot=ClaudeBot&verified=no`), and the trace
has an *operator* line.

Whether the operators' lists loaded is under *status* as *bot address
lists* and in `tempeh ctl status`: how many of them, how old the newest is,
and which the last download did not get. A list that never loaded verifies
nothing, so every claim of its bots is *not verified* until it does. When
they all are, look there first.

### Labyrinth

A crawler that takes what it was refused can get, instead of a 403, pages
of generated nonsense whose links lead to more of them. It spends its time
on them, and what it trains on is worthless. A rule sends it in with
`action: labyrinth`:

```yaml
rules:
  - id: ai-training-crawlers
    when: client.category == "ai_crawler"
    action: labyrinth
  - id: robots-txt-ignored
    when: req.robots == "disallow" && client.ai_purpose in ["training", "search"] && !mcp.endpoint
    action: labyrinth

labyrinth:
  delay: 2s      # each page held this long, in a place of the tarpit's (0 to 30s)
  links: 6       # links per page into the labyrinth (1 to 20)
  corpus: ""     # a text file of your own the pages are made from; "": tempeh's
```

The `labyrinth` block is read at startup.

The pages are an article with headings, paragraphs and a list of links,
`200 OK`, like any page of the site. The text comes from a word chain
learned from a corpus: tempeh's own, written for it (gardens, rivers,
archives, bread), or `corpus`, a text of yours, so they read like your
site. It is nonsense, not misinformation: no fact is bent, the sentences
just lead nowhere.

#### Labyrinth links

The same address gives the same page, on every worker and every time. The
page is made from the host and the path, under the key the workers share,
so fetching it again shows nothing random.

Its links are signed, and no other page holds them. So whoever asks for
one follows the labyrinth: tempeh answers it with the next page, whatever
the rules say (but a block), and the upstream never sees it. Rules see
`req.labyrinth` on such a request, and the trace names `labyrinth.link`. A
link changed by one character, or taken to another host, is an ordinary
address.

#### Who stays out of the labyrinth

- **Order.** An explicit block wins over the labyrinth, and the labyrinth
  wins over a block by score: a crawler sent in stays in even when its
  requests score high. A page of the labyrinth earns no penalty, so it
  does not lead to a ban and out of the labyrinth.
- **Verified search engines** never go in: they get the block instead, so
  your search ranking is safe. The pages also say `noindex`.
- **Auth requests** (nginx, Traefik, Caddy asking tempeh) pass no page on,
  so there the labyrinth is a block.

#### What the labyrinth costs

A page is a few kilobytes made in well under a millisecond. `delay` holds
each one in a place of the tarpit's (`tarpit.max_concurrent`); when they
are all taken, pages go out at once.

The dashboard offers a *labyrinth* filter on its decisions once a rule
that sends there is loaded (enforce or shadow) or a page went out, and a
figure once the window counts a page.
`tempeh ctl events -action labyrinth`, `ctl stats`, and
`tempeh_labyrinth_pages_total` on `/metrics` count them.

---

## Bot management

The dashboard's *bots* page, `/v1/bots` and `tempeh ctl bots` say what
happens to the clients that name a bot, by category. Each category takes
one of:

| Setting | Verified bots | The others |
| --- | --- | --- |
| *rules decide* (the default) | the rules decide | the rules decide |
| `allow` | allowed, past any rule | the rules decide |
| `verified` | allowed, past any rule | blocked |
| `challenge` | challenged | challenged |
| `block` | blocked | blocked |

The categories, with their keys: search engines (`search_engine`), AI
crawlers (`ai_crawler`), AI assistants (`ai_assistant`), AI agents
(`ai_agent`), SEO crawlers (`seo`), monitoring (`monitoring`), tools
(`tool`) and scanners (`scanner`).

*Verified* is `client.bot_verified`: the address is the operator's, by its
published ranges or DNS, or a Web Bot Auth signature checked out (see
[AI bots and agents](#ai-bots-and-agents)).

How a setting combines with the rest:

- Challenge and block never soften what the rules decided.
- An enforced allow rule that matched still wins, as it does over attack
  mode. A bypass waives them like everything else.
- The decision lists the setting as `bots.<category>`.

Settings are `bots.categories` in tempeh.yaml (`ai_crawler: challenge`),
[written there](#written-into-tempehyaml) where tempeh may write its config
file. Elsewhere they are kept in `bots.json` next to `state.bans_file`,
shared by all workers. Either way they take effect at once. A category or
setting tempeh doesn't know in `bots.categories` stops the start or the
reload.

The page also lists the bots that came, with their operator and how many of
their requests were verified. Many requests that are *not verified* under a
name that can be checked are others borrowing it. A bot tempeh cannot check
says *no check*. `tempeh ctl bots known` lists the bots tempeh recognizes.

### Bot score

`client.bot_score` says how likely a request is automated, from 0 to 100,
apart from the risk score the rules add up. A client that names a bot or a
tool scores 100, verified or not. Every other client starts from what its
User-Agent says:

| User-Agent | Starts at |
|---|---|
| none | 95 |
| neither a browser nor a known bot | 70 |
| a browser | 10 |

Then it gains for what doesn't fit a browser, and loses for coming back.
The score stays within 0 to 100:

| Signal | Points |
|---|---|
| a handshake that is not the browser's | +45 |
| another operating system's TCP stack | +30 |
| an HTTP/2 stack that is not the browser's | +30 |
| each thing the browser always sends and the request lacks | +15, at most +35 |
| no `Accept-Language` | +15 |
| a hosting network | +20 |
| a relay in front of it | +10 |
| more than 120 requests a minute | +15 |
| more than 60 paths a minute | +15 |
| came back with the visitor cookie | -15 |
| solved a challenge earlier | -30 |

The bots page shows the requests by score band, in five bands of 20
(0-19 up to 80-100).

```yaml
- id: challenge-likely-bots
  when: client.bot_score >= 60 && !client.bot_verified && req.path_normalized.startsWith("/shop")
  action: challenge
```

## MCP servers

MCP servers (Model Context Protocol, Streamable HTTP) are called by
programs: Claude and ChatGPT connectors, IDEs, agents, SDK scripts. To
tempeh's browser checks they look like scripts. A challenge would lock them
out, and a fetcher from Claude's or ChatGPT's network that fails a bot check
would be turned away.

So an MCP endpoint gets checks of its own, and the browser checks stay out
of the way.

```yaml
mcp:
  endpoints:
    # Public, for Claude, ChatGPT and IDE clients, with OAuth
    - name: docs
      host: mcp.example.com
      path: /mcp
      origins: ["https://claude.ai"]   # browser-based clients you allow
      tools: {deny: ["delete_*", "admin_*"]}
      rate: 120                        # messages per minute per session
    # Internal, for known clients only; the server has no OAuth
    - name: ops
      host: ops.example.com
      path: /mcp
      auth: upstream
      clients: [10.0.0.0/8]
      methods: [initialize, ping, "notifications/*", "tools/*"]
```

### MCP endpoint options

| Key | What it does | Default |
|---|---|---|
| `name` | names the endpoint in decisions and stats | host and path |
| `host` | the host, or `*.example.com` for subdomains | |
| `path` | the endpoint, and everything below it | |
| `mode` | `shadow` records what would be refused | `enforce` |
| `auth` | `bearer`: 401 without a token; `upstream`: the server checks | `bearer` |
| `resource_metadata` | the metadata address that 401 names | see [below](#bearer-tokens-and-origin) |
| `origins` | browser origins allowed besides the endpoint's own | none |
| `clients` | only these addresses or networks may call | anyone |
| `methods` | allowed JSON-RPC methods (`tools/*` for a group) | all |
| `tools` | `allow` and `deny` filter `tools/call` by tool name | all tools |
| `max_body` | one message, read whole before the rules run | 256K |
| `rate` | messages per minute per session; more get 429 | no limit |
| `oauth_paths` | OAuth paths on the host that belong to the endpoint | the metadata documents |

### Matching MCP endpoints

Endpoints are configured by host and path, never recognised by what a
request says about itself: anyone can send an `Mcp-Session-Id`.

- A path covers everything below it (`/mcp` is also `/mcp/<id>`).
- A `*` stands for one whole segment, for services with a URL per server
  (`path: /servers/*/mcp`). The 401 then names the metadata of the path the
  request took (`/.well-known/oauth-protected-resource/servers/<id>/mcp`).
- `*.example.com` in `host` covers subdomains.

The endpoint's checks apply to every spelling some router takes for its
path (`/MCP`, `/x/..;/mcp`, `\mcp`). Being spared challenges and attack
mode takes the path as written, since
`/admin/..;/.well-known/oauth-protected-resource` is `/admin` to every
router but Tomcat's.

### What changes on an MCP endpoint

These apply to the path and everything below it.

#### No browser checks on MCP endpoints

The default policies that judge browsers (`scripted-client`,
`no-user-agent`, `browser-without-accept-language`, `ua-tls-mismatch`,
`ai-bot-unverified`, `ai-operator-rate`) carry `!mcp.endpoint`. Add it to
your own rules of that kind.

A challenge, from a rule or `thresholds.challenge`, is skipped and recorded
as `mcp.no_challenge`. Attack rules, Sigma, bans, body limits and the
kernel blocklist still apply.

#### OAuth metadata paths

The OAuth metadata is part of the endpoint. On the endpoint's host these
paths, and what is below them, get the same treatment, without a token,
since clients read them before they have one:

- `/.well-known/oauth-protected-resource`
- `/.well-known/oauth-authorization-server`
- `/.well-known/openid-configuration`

Add `/token` or `/register` to `oauth_paths` if your authorization server
lives on the same host. `oauth_paths` replaces the list, so name the
metadata documents too; a `*` in it stands for one whole segment. Leave the
page you log in on (`/authorize`) out: your browser opens it, not the AI
platform.

Those under `/.well-known/` are read with GET. The others take POST as
well, when asked for as written: another spelling of one
(`/admin/..;/oauth/token`) may reach another handler, so it is read with
GET only.

<details>
<summary>OAuth paths below the endpoint</summary>

An OAuth path may lie below the endpoint's (`/mcp/oauth`) and wins there:
what is below it is no MCP message.

A path below the endpoint as written that becomes an OAuth path only once
`;parameters` are dropped or `\` is read as `/`
(`/mcp/..;/.well-known/oauth-protected-resource`) is the endpoint, with its
token and tool checks: a router that serves `/mcp/` hands it to the MCP
server.

</details>

#### Bearer tokens and Origin

With `auth: bearer` (the default) a request without a bearer token gets 401
and
`WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource<path>"`,
which is how an MCP client starts OAuth. `resource_metadata` overrides the
address. tempeh doesn't validate the token; the server does. With
`auth: upstream` tempeh leaves it to the server entirely.

A browser's `Origin` must be the endpoint's own or in `origins`. MCP servers
must check it against DNS rebinding, and tempeh does it for them.

#### MCP protocol checks

Messages are POSTed JSON-RPC 2.0 (`application/json`), read whole up to
`max_body` (256K) before the rules run, so every method in a batch is seen.
Streams are GETs that accept `text/event-stream`; DELETE ends a session.
`MCP-Protocol-Version` must look like a version.

What can be checked on the headers (client, Origin, token, content type) is
checked before the body is read.

A message whose keys a server could read differently is refused: `"name"`
next to `"NAME"`, a key twice, or a key that only matches `method`,
`params`, `name` or `uri` when folded. Go's JSON decoder folds case, even
`ſ` to `s`; JavaScript and Python don't. Otherwise tempeh could check one
tool while the server runs another.

<details>
<summary>Memory for messages being read</summary>

All messages being read share 64 MiB. A message holds its `Content-Length`
of it (`max_body` when it has none), then only its size until the upstream
has answered. One client (an address, or an IPv6 /64) may hold 4 MiB of
it, and gets 429 beyond that. Beyond the 64 MiB a message gets 503 and
`Retry-After`.

</details>

#### MCP calls, clients and rates

- **What may be called.** `methods` allows JSON-RPC methods. `tools.allow`
  and `tools.deny` filter `tools/call` by tool name (globs; deny wins).
  With an allow list, only those tools may be called.
- **Who.** `clients` restricts the endpoint to addresses. A visitor of an
  [onion service](#onion-services-tor) is no internal client even though
  its address lies in `fc00::/7`: it matches only an entry inside
  `fc00:dead:beef:4dad::/96`, never a wider range around it.
- **How often.** `rate` caps messages per minute per session with 429 and
  `Retry-After`. Only sessions the server started count as sessions. An
  `Mcp-Session-Id` tempeh hasn't seen the server hand out counts towards the
  client's address (its /64 for IPv6), so making up a new one per message
  doesn't escape the limit.
- **Refusals cost no reputation.** One AI platform's address carries many
  people's MCP clients; a refused call must not get the platform blocked
  for everyone.
- **`mode: shadow`** records what would be refused (`mcp.tool`,
  `mcp.auth`, ...) without refusing it.

### MCP in rules and on the dashboard

Rules see:

- in CEL: `mcp.endpoint`, `mcp.name`, `mcp.kind` (`message`, `stream`,
  `end`, `preflight`, `discovery`), `mcp.method`, `mcp.methods`,
  `mcp.tools`, `mcp.resources`, `mcp.prompts`, `mcp.batch`, `mcp.valid`,
  `mcp.session`, `mcp.protocol_version` and `mcp.rate_1m`;
- in Sigma: `mcp.method`, `mcp.tool` and `mcp.resource`.

```yaml
  - id: mcp-file-resources
    title: MCP clients reading local files through a resource
    when: mcp.resources.exists(u, u.startsWith("file://"))
    action: block
```

The session id is redacted in the event log (`mcp-session-id` is in the
default `events.redact_headers`).

The dashboard lists **MCP calls** (endpoint and tool or method). A click
shows those decisions (`?mcp=docs: tools/list`, or `?mcp=docs` for all of
an endpoint's), and the trace has an *mcp* line.

---

## APIs (OpenAPI)

Most APIs describe themselves: FastAPI, Spring, NestJS, ASP.NET and most
other frameworks serve an OpenAPI document of every endpoint, with its
parameters and the body it takes. tempeh reads that document and checks
each request against it.

So the rules can tell an API's own clients from a scanner guessing
endpoints, or from a request with fields the API never asked for. Requests
that are not in the document are refused, not just requests that look like
an attack (a positive security model).

```yaml
openapi:
  apis:
    # The document is looked for on the upstream: /openapi.json,
    # /api/openapi.json, /swagger.json, /v3/api-docs, ...
    - host: shop.example.com
    # Or named: a path on the upstream, a URL, or a file
    - name: billing
      host: api.example.com
      path: /billing           # only requests below it are checked
      spec: /billing/openapi.json
    - host: partner.example.com
      file: /etc/tempeh/partner-api.yaml
    # One document for every subdomain, fetched under one name
    - host: "*.tenants.example.com"
      document_host: demo.tenants.example.com
    # The API's own documentation pages are not in its document
    - host: app.example.com
      unchecked: [/docs, /redoc]
```

### OpenAPI options

| Key (`openapi.apis`) | What it does | Default |
|---|---|---|
| `name` | names the API in decisions | host and path |
| `host` | the host, or `*.example.com` for subdomains | |
| `path` | only requests at and below it are checked | the document's server path, or the whole host |
| `base` | what the document's paths are relative to | its first server's path |
| `spec` | `auto`, a path on the upstream, an `http(s)://` URL, or `none` | `auto` |
| `file` | a document on disk, in place of `spec` | |
| `document_host` | for a `*.` host: the served name its document is fetched under | |
| `refresh` | how often the document is fetched again | 10m |
| `max_body` | a body is read whole up to this to check it | 1M |
| `unchecked` | paths the document is not about, with what is below them | none |

Settings apply on reload.

### Where the API document comes from

With `spec: auto` (the default) tempeh asks the upstream that serves the
host for the usual paths, first below `path` and then from the root, the
same way requests get there. It uses the first OpenAPI 3 document it finds
that reaches the same backend as `path`: one at the root that another
route sends elsewhere describes another API, and is left alone. Without a
`path`, the document's own base says what it covers, wherever it is found.

**One document per API.** Every request under an API's `path` is checked
against its one document, whichever route takes it. Where routes send
parts of that path to different backends (`/api/v2` to a second one, a
`when` on a version header, GET and POST to different services), give
each backend's API an entry with its own `path`, or point `spec` or `file`
at one document that holds them all. tempeh names such APIs (with a
`path`, their document fetched from the upstream) when the config loads,
in the log, in `tempeh check` and in the answer to a reload.

`spec` can also be a path on the upstream, or an `http(s)://` URL. A user
and password or a key in its query are kept out of the status, the
dashboard and the log. `file` reads one from disk, which `tempeh check`
already loads.

A `*.` host that fetches its document from the upstream (`spec: auto` or a
path) names in `document_host` the served name it is fetched under. One
document serves every subdomain, so no request's Host may pick where it
comes from. Only hosts tempeh serves (`hosts`) start a fetch, of a document
or of robots.txt.

Documents are read in JSON or YAML, OpenAPI 3.0 or 3.1, up to 16 MiB.
Swagger 2.0 needs converting first.

**When it is read.** The first request to the API fetches the document,
then it is fetched again every `refresh` (10m). Requests are never held up
for it: until the document is in, they are not checked. When a fetch fails,
the last document stays in force.

`tempeh ctl openapi` and `GET /v1/openapi` show which document each API
uses, where it was found and the last error. The log notes each document
loaded.

### What is checked against the document

**Which requests.** `path` limits the API to a part of the host. By
default it is the path of the document's first server (`/api` for
`servers: [{url: /api}]`), or else the whole host. The document's paths
are taken as relative to `base` (default: that same server path).

**What is left out.** The document itself is never checked, nor what
`unchecked` lists: paths, as visitors request them, that the document is
not about, each with what is below it. The API's own documentation pages
are the usual case (`unchecked: [/api/docs, /api/redoc]` for FastAPI's
Swagger UI and ReDoc).

Their requests are not checked and not learned as missing from the
document, and what was learned there before no longer counts; the rules
still see them. tempeh leaves no such page out on its own: an app may serve
endpoints under `/docs`.

**Paths and methods.** The path and the method must be in the document.

- A literal segment wins over a template (`/items/latest` before
  `/items/{id}`).
- HEAD counts as GET, OPTIONS on a known path as a CORS preflight, and a
  trailing slash is ignored.
- A path parameter is one segment, and an encoded slash stays in it:
  `/targets/registry.example.com%2Forg%2Fimage/history` is
  `/targets/{target}/history` with the target
  `registry.example.com/org/image`.
- A segment that hides `.` or `..` between encoded slashes is read as the
  decoded path, the one an upstream that decodes would route.

**Parameters and bodies.** Path, query and header parameters are checked
against their schemas, numbers and booleans read from their text, arrays
split by their `style`. A JSON or form body is checked against its schema;
other types only by their media type.

**Bodies.** A body is read whole, up to the API's `max_body` (1M), before
the rules run, gzip and deflate taken off first. All bodies read that way
share 64 MiB. A larger body is checked while it streams, as any other, and
`api.body_unchecked` says its schema was not checked.

#### Supported schema keywords

`type`, `enum`, `const`, `required`, `properties`, `additionalProperties`,
`patternProperties`, `items`, `prefixItems`, lengths, counts and ranges,
`multipleOf` (exactly, without rounding), `pattern` (as RE2; one RE2 can't
read is skipped), `uniqueItems`, `allOf`, `anyOf`, `oneOf`, `not`,
`nullable` (3.0) and local `$ref`s, recursive ones too.

- A `readOnly` property is never required in a request.
- A key in a request body that is a declared property only without case
  (`ROLE` for `role`) is a violation. Go's `encoding/json` and .NET's
  serializers bind it to the property, so its value would reach the app
  unchecked.
- `format` is not checked, and neither are external references.

### API rules

Rules see:

| Field | Holds |
|---|---|
| `api.checked` | a document covers the request |
| `api.name` | the API's name |
| `api.operation` | the `operationId`, or `GET /items/{id}` |
| `api.unknown` | path or method not in the document |
| `api.violations` | a list such as `query.limit: is more than 100`, at most 10 |
| `api.body_unchecked` | the document describes the body, and tempeh did not have all of it to check |

A violation of a body reads like `body.is_admin: is not a property it may
have`. Two default rules watch in shadow mode:

| Rule | When | Does |
|---|---|---|
| `api-unknown-endpoint` | `api.unknown` | block |
| `api-schema-violation` | `size(api.violations) > 0` | block |

A document that lags behind the code makes them fire for the API's own
clients, so watch them before you enforce them (`tempeh ctl events -rule
api-unknown-endpoint`). The trace and the dashboard name the operation and
each violation. To enforce for one API only:

```yaml
  - id: billing-api-only
    title: Only what the billing API describes
    when: api.name == "billing" && (api.unknown || size(api.violations) > 0)
    action: block
```

A reverse proxy's auth request carries no body, so there only the path and
the parameters are checked. On an [MCP endpoint](#mcp-servers) its own
checks apply instead.

### What clients use (discovery)

Not every API has a document, and not every document has every endpoint.
So tempeh also learns, for each API in `openapi.apis`, the endpoints its
clients use. It learns from every request the upstream answered with 2xx
or 3xx: a scanner's guesses mostly get 404, and a refused request never
gets there. For an API without a document, `spec: none` makes tempeh only
learn:

```yaml
openapi:
  apis:
    - name: orders
      host: api.example.com
      path: /v2
      base: /v2
      spec: none
```

#### What is learned per endpoint

An endpoint is a method and a path. Segments that name one thing among many
(numbers, UUIDs, hashes, tokens) become parameters (`/orders/{id}`, as
[Costs](#costs) groups routes). When the request matched the document, the
document's own path and `operationId` are used. For each endpoint tempeh
keeps:

- calls, answers by class, first and last seen;
- the query parameters and their types, and the content types;
- the shape of JSON and form bodies: types, formats such as `uuid`,
  `date-time` and `email`, and the properties every one of at least five
  objects had.

The shape is taken from every body at first, then from one in 50, up to 64
KiB each.

<details>
<summary>Discovery bounds</summary>

Up to 1000 endpoints per API (further requests are counted as dropped), 50
query parameters per endpoint and 64 properties per object, nested up to 8
deep. Paths longer than 8 segments, and paths with braces in them, are not
learned.

</details>

#### Endpoints the document lacks

An endpoint clients use that the document does not have is marked: an API
nobody wrote down (a *shadow API*), an old version still in use, or a
document behind the code. `tempeh ctl openapi` counts them per API.

On the *apis* page an endpoint opens the decisions of its operation. For
one the document lacks, it opens all the API's requests the document lacks
(`api=` and `op=` on `/v1/events`, `-api` and `-op` on `tempeh ctl
events`, `op=unknown`). The trace's *api* line does the same, and a
filtered list can be [shared](#sharing-a-decision).

#### A draft document

What was learned can be written as an OpenAPI 3.1 document:

- the dashboard's *apis* page downloads it;
- `tempeh ctl openapi <api> -draft` prints it;
- `GET /v1/openapi/draft?api=<name>` returns it.

Endpoints the document lacks carry `x-tempeh-undocumented: true`. The draft
holds what clients sent, not what the API takes, so read it and fill it in.
Then give it to tempeh as the API's `file` and its requests are checked
against it.

#### Where learned endpoints are kept

Each worker learns from its own share of the traffic and saves what it
learned every minute and when it stops: to `openapi-learned/<node>.json`
next to `state.bans_file`, or with `cluster.redis` to Redis. A restarted
worker carries on from there. Every worker lists and drafts what all of
them learned, the others' share as of their last save.

An API whose settings change (`host`, `path`, `base`, `spec` or `file`)
starts over. Without `state.bans_file` or Redis it stays in memory;
download the draft to keep it.

---

## Challenges

Between a clean visitor and a clear attacker lies a grey zone: a headless
browser, a script that claims to be Chrome, a score that is suspicious but
not damning. Blocking it hits people; letting it through lets the scrapers
in. A challenge asks the client to prove that it runs a browser. That costs a
person a moment, once an hour, and a scraper a real browser per address.

```yaml
thresholds:
  challenge: 30    # 0 (the default): never challenge by score
  tarpit: 50
  block: 80

challenge:
  difficulty: 16   # leading zero bits: ~65,000 SHA-256 hashes, well under a second
  max_difficulty: 20   # riskier requests work longer, up to this (default difficulty + 4)
  difficulty_step: 20  # one bit more (twice the work) for every 20 points of score
  ttl: 1h          # how long a solved challenge counts
  method: work     # work: proof of work in JavaScript; wait: no JavaScript; either: both
  wait: 5s         # how long the wait holds the page
  key_file: /data/challenge.key   # created on first start; workers share it
  checks: enforce  # browser checks of the proof of work: enforce, shadow or off
  cookie: tempeh_clearance       # the clearance cookie's name
```

Rules can ask for one too, with `action: challenge` (also in a Sigma
`overrides` entry):

```yaml
  - id: search-from-mismatched-clients
    when: req.path_normalized.startsWith("/search") && client.ua_tls_mismatch
    action: challenge
```

All `challenge` settings but `key_file` and `private_tokens` apply on
reload. A value out of range stops the start or the reload:

| Key | Range |
|---|---|
| `difficulty` | 1 to 28 bits |
| `max_difficulty` | `difficulty` to 28 (default `difficulty` + 4, at most 28) |
| `difficulty_step` | at least 1 |
| `ttl` | at least 1m |
| `wait` | whole seconds from 1s to 30s |

### What the challenged client sees

A browser tab (a GET or HEAD navigation) gets a small page served by tempeh
itself, with no external resources and a strict CSP. It finds the proof of
work, posts it to `/.tempeh/challenge`, gets the clearance cookie and
reloads. Until the cookie expires, the client's challenge decisions become
allows. In the tested setup, Chromium solved difficulty 16 and had the page
in under half a second. Its look and words are yours: see [Pages](#pages).

Other requests without a clearance (fetches, API calls, form posts) get a
plain 403, since they can't run the page. A browser that loaded a page
first has the cookie for them too.

- **No JavaScript, no cookies.** The page says what it needs. It also
  notices a clearance that didn't come back (cookies blocked, or an address
  that changes between requests) instead of reloading forever.
- **Wrong answers.** A forged token, one issued to another client, or a
  wrong proof is blocked and adds `state.block_penalty` like any block. An
  expired one gets a fresh challenge.
- **Order.** allow, block, labyrinth, block by score, tarpit, tarpit by
  score, then challenge. A clearance only answers a challenge: a client
  scoring above the tarpit threshold is still tarpitted.

### Challenge difficulty

Riskier requests work longer. The proof of work grows with the request's
score: one bit more, twice the hashes, for every `difficulty_step` (20)
points, up to `max_difficulty` (`difficulty` + 4).

A request with score 0 gets `difficulty`, one with score 45 two bits more
(four times the work), one with 79 three more. A person pays this once per
clearance; a scraper rotating addresses pays it for every address, and more
the worse its requests look.

The decision's reason names the bits when they are above `difficulty`. The
wait without JavaScript stays as long as it is.

### Browser checks in the challenge

While it works, the page measures what a browser under automation tends to
give away and sends it with the answer. `checks` is `enforce` by default.

**Refused like a wrong answer:**

- `navigator.webdriver` is set (WebDriver, Playwright, Puppeteer);
- a headless Chrome in the user agent or its client hints;
- objects that drivers and test tools leave on the page (chromedriver's
  `cdc_`, Selenium, PhantomJS, Playwright, Puppeteer, Cypress).

**A second proof of work**, four bits harder (sixteen times the work, up to
24 bits), which then counts:

- the page's user agent differs from the request's;
- a Chromium browser without client hints over HTTPS;
- the client hints or `navigator.platform` name another operating system
  than the user agent;
- no languages, or another first one than `Accept-Language`;
- software rendering without a GPU (SwiftShader, llvmpipe);
- a Chrome user agent without `window.chrome`;
- no findings at all (a solver of its own).

All of it comes from the client, so a finding is evidence of automation,
never proof of a person. Clean findings earn nothing. A framework that does
not hide itself is refused, and one that does has to make its page agree
with its headers and pays more work on every address.

The checks leave out what privacy browsers change on purpose (canvas and
audio fingerprints, the time zone, plugins). So Tor Browser, Mullvad
Browser, LibreWolf, Brave and Firefox with `resistFingerprinting` pass as
themselves. A browser with one quirk (a Linux desktop without GPU drivers,
a user-agent switcher) works a few seconds longer.

Tested with headless Chromium 157: as it comes it is refused
(`navigator.webdriver`). With that hidden and a spoofed user agent it does
the second round (software rendering, no `window.chrome`).

Nothing measured is kept: the trace names what was found
(`challenge.automation`, `challenge.checks`). `shadow` only records what it
would have done, `off` measures nothing. The wait without JavaScript has no
checks.

### The clearance cookie

The cookie can't be passed around. Challenges and clearances are signed
(HMAC-SHA256) and bound to:

- the client's network: /24 for IPv4, /64 for IPv6, the circuit for a
  visitor of an [onion service](#onion-services-tor);
- its JA4;
- its User-Agent;
- the host.

Copied into a script with another TLS stack or onto another machine, the
cookie is worthless, and one solved challenge doesn't clear a botnet. It is
`HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS (also behind a trusted
proxy that sends `X-Forwarded-Proto: https`). The upstream never sees it.

**Its name** is `tempeh_clearance`, or what `challenge.cookie` says, for
example a name that doesn't tell a visitor what guards the site. It must be
a cookie name (letters, digits and `` !#$%&'*+-.^_`|~ ``, at most 64) other
than the visitor cookie's. `__Host-` and `__Secure-` names are refused,
since browsers drop those over plain HTTP. A new name applies on reload and
ends the clearances given under the old one: those visitors solve one
challenge again.

**Several workers** must share `key_file`. Otherwise a client that moves to
another worker is challenged again; tempeh warns about it at startup.

### The wait without JavaScript

With `method: wait` the page has no script. After `wait` it reloads itself
(a meta refresh) to `/.tempeh/challenge`, which sets the cookie and sends
the browser back where it was going. Coming back early is a wrong answer.
The cookie is bound the same way.

The wait proves less than the proof of work: only that the client reads
HTML and takes its time. It stops scripts that only fetch, not crawlers
that render pages.

`method: either` gives browsers with JavaScript the proof of work and those
without it the wait. A scraper can take the wait as well, so choose it
where visitors without JavaScript matter more: Tor Browser at its safest
level, text browsers, people who turn scripts off.

### What a challenge doesn't stop

A real browser solves it, and so does a headless one that hides itself
well, at the price of the harder round. A challenge raises the price of
scraping and stops simple scripts and careless automation, not an attacker
who drives a real browser on every address. Keep block and tarpit rules for
what is clearly malicious.

> [!IMPORTANT]
> APIs that scripts use need an allow rule, or to stay out of challenge
> rules: a challenge by score applies everywhere.

### Watching challenges

The dashboard shows a *challenged* figure and filter once challenges are
on. Also available:

- `tempeh ctl events -action challenge`;
- the `challenged` and `solved` counters in `ctl status`;
- on `/metrics`: `tempeh_requests_total{action="challenge"}`,
  `tempeh_challenges_solved_total`, `tempeh_challenges_failed_total`,
  `tempeh_challenges_automated_total` and `tempeh_challenges_harder_total`.

### Which browsers pass

A browser needs cookies, and for `work` JavaScript. The page computes
SHA-256 itself, without WebCrypto, so it also runs where pages are not a
secure context: plain HTTP and onion services. `wait` needs only a meta
refresh. A ✓ in the `work` column means the browser has the page in about a
second and the [browser checks](#browser-checks-in-the-challenge) find
nothing to add a round for.

| Browser | `work` | `wait` |
|---|---|---|
| Chrome, Edge, Opera, Vivaldi, Samsung Internet (desktop and Android) | ✓ | ✓ |
| Brave, also with Shields blocking fingerprinting | ✓. What it randomises (canvas, audio, WebGL readings) is not measured. | ✓ |
| Firefox, also with `privacy.resistFingerprinting` | ✓ | ✓ |
| Safari on macOS, iOS and iPadOS, and every browser on iOS | ✓, or none at all with a [Private Access Token](#without-the-wait-privacy-pass) | ✓ |
| Safari in Lockdown Mode | ✓, slower: JavaScript runs without its JIT | ✓ |
| Tor Browser, *Standard* | ✓ | ✓ |
| Tor Browser, *Safer* | ✓ over HTTPS and on onion services (`.onion` counts as secure). Plain HTTP sites get no JavaScript. | ✓ |
| Tor Browser, *Safest* | no JavaScript | ✓ |
| Mullvad Browser, LibreWolf | ✓ | ✓ |
| A Linux desktop without GPU drivers | a second round: software rendering (llvmpipe) | ✓ |
| A user-agent switcher, JShelter, or another extension that changes `navigator` | often a second round: the page's user agent or platform differs from the request's | ✓ |
| NoScript, or JavaScript turned off | no JavaScript | ✓ |
| lynx, w3m | no JavaScript | ✓ if it follows the refresh and accepts the cookie |
| Headless Chromium, Playwright, Puppeteer, Selenium | refused. Tested with headless Chromium 157. Hidden well, it gets a second round. | ✓: the wait proves less |
| curl, wget, scripts | can't run the page | fetches without a clearance get a 403 |

lynx shows the refresh as a link: follow it once the wait is over, since
earlier is a wrong answer.

Chromium over HTTPS sends client hints, and the checks expect them there.
Over plain HTTP, such as an onion service, they are not asked for, so
Brave's Tor windows pass as they are. Visitors without JavaScript get the
wait only with `method: wait` or `either`. With `work` alone the page asks
them to turn JavaScript on.

Not every row is tested by hand. A row without a test follows from what
that browser sends to the checks. If a browser fails where this table says
it passes, the trace names the finding (`challenge.checks`).

### Without the wait: Privacy Pass

Safari on iOS 16, iPadOS 16 and macOS Ventura and later can prove it is a
real device without anyone solving anything: Apple's *Private Access
Tokens*, which are Privacy Pass (RFC 9576 to 9578). The device's Apple
account vouches for it to an issuer, the issuer signs a token, and the
site learns only that the token is valid. It doesn't learn who the
visitor is, and the issuer doesn't learn which site it was for.

```yaml
challenge:
  private_tokens:
    issuers: [issuer.example.net]   # the issuers whose tokens you take
    max_age: 5m                     # how long a challenge's token is taken
```

`private_tokens` is read at startup. `issuers` are the issuers' server
names; `max_age` is 1m to 1h.

#### How a Private Access Token is redeemed

With issuers set, a challenge is a 401 with a `WWW-Authenticate:
PrivateToken` challenge per issuer, carrying the issuer's key, and with the
challenge page as its body. Safari fetches a token and sends the same
request again with `Authorization: PrivateToken`. tempeh verifies it, lets
the request through and sets the clearance cookie, as a solved proof of
work does. The visitor sees nothing.

Every other browser, and Safari without a token, gets the page and solves
the proof of work as before. API clients built on Apple's URLSession answer
the challenge too.

A reverse proxy asking tempeh (an auth request) passes no 401 on to the
browser, so there the challenge stays the page.

#### Which tokens tempeh takes

Only publicly verifiable tokens (type 2, Blind RSA 2048): tempeh needs the
issuer's public key, not the issuer. It reads the keys from the issuer's
directory (`/.well-known/private-token-issuer-directory`) and again every
hour; an issuer is offered once its keys are in. The signature is
RSASSA-PSS with SHA-384, checked against the RFC's test vector.

A token is bound like a challenge. It answers a challenge whose redemption
context tempeh derives from the client's network (/24, /64), JA4,
User-Agent and host, and from the time (`max_age`), and names the host as
its origin. A token fetched by one client is worth nothing to another, and
nothing after two `max_age` windows. A token counts once on a worker.
tempeh stores no state for any of it.

#### Which issuers

Apple's attester issues tokens only for issuers Apple accepts, and those
issuers decide which sites may use them. Cloudflare and Fastly ran issuers
for this, and Cloudflare's demo issuer (`demo-pat.issuer.cloudflare.com`)
is there for testing. A production issuer is an arrangement with its
operator. tempeh offers what you list and checks it; it does not pick an
issuer for you.

**Watching it.** `challenge.private_token` in the trace,
`tempeh_private_tokens_redeemed_total` and
`tempeh_private_tokens_refused_total` on `/metrics`, `tokens` in
`ctl status`.

---

## Pages

tempeh answers some requests itself: the challenge, a block, and an error
when the upstream doesn't answer. A browser that navigates gets a page;
scripts and API calls get a line of text. tempeh can also show its error
page in place of the upstream's errors. Every page can wear your site's
look and speak your visitors' language, for all hosts and per host:

```yaml
pages:
  site_name: Example Shop
  logo: /etc/tempeh/logo.svg       # PNG, JPEG, GIF, WebP or SVG, up to 64 KB
  lang: en                         # the language of texts
  font: sans                       # sans, serif or mono, the system's own
  light: {background: "#f6f5f1", text: "#1d1d1b", muted: "#5c5b56", line: "#d9d7cf", accent: "#2f6f3e", error: "#a8261d"}
  dark:  {accent: "#7cc48a"}       # each color can be set alone
  texts:
    title: Checking your browser
    message: This site makes sure a browser is visiting. It takes a moment, then the page loads by itself.
    blocked_title: Request blocked
    blocked_message: |
      This site did not accept the request.

      If you think that is a mistake, contact us and give the reference below.
    # also: noscript, no_cookies, failed, unreachable, reference, and the
    # error pages' not_found_*, denied_*, unavailable_*, server_error_*,
    # error_* (_title, _message) and home
  errors: [502, 503, 504]          # the upstream's errors a page load gets tempeh's page for; default: none
  translate: true                  # in the visitor's language (Accept-Language), where there are texts
  translations:                    # your own texts in other languages, text by text
    de:
      blocked_message: |
        Diese Seite hat die Anfrage nicht angenommen.

        Wenn Sie das für einen Fehler halten, schreiben Sie uns und nennen Sie die Referenz unten.
  links:                           # at the foot of every page, up to 8
    - {text: Contact, url: "mailto:help@example.com"}
    - {text: Privacy, url: "https://example.com/privacy"}
  hosts:
    shop.example.com:              # or *.example.com for every subdomain
      site_name: Example Outlet
      light: {accent: "#8a3b12"}
```

**tempeh's look by default:** its amber on warm dark (and the same warmth
in light), its logo and its name. `logo: none` and `site_name: ""` take
them off; your own logo and name replace them.

**Every visitor reads the reference**, the request id, so they can quote
it when they write to you: `tempeh ctl why <id>` shows what happened.

### Page texts

Each page has texts of its own under `texts`:

| Page | Texts |
|---|---|
| the challenge | `title` (heading and tab title), `message`, `noscript` (JavaScript is off), `no_cookies` (the cookie did not stick), `failed` (the answer was refused), `unreachable` (the answer could not be sent) |
| the blocked page | `blocked_title`, `blocked_message` |
| the error pages | `not_found_*`, `denied_*`, `unavailable_*`, `server_error_*`, `error_*` (each `_title` and `_message`), `home` |
| a [shared link](#sharing-a-decision) | `share_title`, `share_message`, `share_button`, `share_gone_title`, `share_gone_message` |
| every page | `reference`, the label of the request id |

### Settings, not markup

Every page is seen by visitors of every host behind tempeh, so a theme
can't add HTML, CSS or scripts:

- texts are escaped (a blank line starts a paragraph);
- colors are hex values;
- fonts are one of three;
- links are `http`, `https` or `mailto`.

The logo is read from a file and embedded in the page, so the pages still
load nothing from elsewhere and keep their strict CSP. An SVG logo is shown
as an image: scripts in it don't run.

The settings are checked like the rest of the configuration. A wrong
color, an unknown key, a missing logo file or a `javascript:` link stops
the start or the reload, with the field named. A reload applies the theme
and re-reads the logos.

### Pages in the visitor's language

With `translate`, on by default, the pages follow the browser's
`Accept-Language`. tempeh brings texts in English, German, Spanish, French,
Italian, Japanese, Dutch, Polish, Portuguese, Swedish and simplified
Chinese. `translations` adds languages (`pt-BR`, `cs`, …) or changes single
texts in one.

- A text left at its default is translated.
- A text you changed stays as you wrote it, in every language, until
  `translations` has it in that language.
- `lang` is the language of `texts`. Browsers that ask for none of the
  languages get it.
- The plain-text answers to scripts and API calls stay in English.

### Page settings per host

Overrides under `hosts` start from the settings for all hosts, not from
each other. An exact host wins over `*.domain`, the closest domain over a
farther one. A language under `translations` in an override replaces that
language's entry for all hosts.

### tempeh's error pages

When tempeh can't reach the upstream, a page load gets the "unavailable"
page with 502, or 504 when the upstream took too long to answer. `errors`
lists the upstream's statuses that a page load gets tempeh's page for as
well:

| Status | Page | Link to the start page |
|---|---|---|
| 404, 410 | not found | yes |
| 403 | denied | yes |
| 502, 503, 504 | unavailable | no |
| other 5xx | server error | no |
| other 4xx | error | yes |

- **Only page loads.** A request counts as one if it is a `GET` or `HEAD`
  with `Sec-Fetch-Mode: navigate`, or, from a browser that doesn't send
  that header, `Accept: text/html`. `fetch()`, API clients and images keep
  the app's answer, so an app that reads its own 404 or 422 keeps working.
- **Status and headers stay**, such as `Retry-After`, `Set-Cookie` and
  `Strict-Transport-Security`. Only what describes the body goes with it
  (`Content-Type`, `Content-Length`, `ETag`, `Cache-Control`, `Link`, the
  app's CSP).
- **Not 401 and 407**: they ask the browser for a login.
- **Per host**: an app with error pages of its own keeps them with
  `hosts: {app.example.com: {errors: []}}`.
- **In auth-request mode**, tempeh never sees the responses: the proxy's
  `error_page` stays in charge.

### The page editor

**The dashboard** has an editor with a preview, under *configure* →
*pages*. Pick a host and a page: the challenge, the blocked page, an error
page by its status, the shared link and its report, the link gone.

The fields are that page's texts first, then what every page shares (name,
language, font, colors and the links at the foot). The preview beside them
shows it in light and dark and as a visitor asking for a language sees it.
Texts of the other pages keep what you typed while you look at another.

Then *save to tempeh.yaml*, where tempeh may [write its config
file](#written-into-tempehyaml): for every host key by key, for one host its
override whole. Elsewhere copy the YAML it writes: the drafts go through
the same checks as the configuration, and nothing changes until the YAML
is in `tempeh.yaml` and tempeh reloads.

<p align="center">
  <img src="./docs/dashboard-pages.png" alt="The page editor in the dashboard: the page tabs over both columns, the challenge page's texts, then name, language, font, colors and links for every page, a preview of the challenge page, and the YAML it writes" width="100%" />
</p>

---

## Sharing a decision

Someone writes that they were blocked and quotes the reference from the
blocked page. Find the decision, share it, and send them the link: they
see what happened and why, without the dashboard.

```sh
tempeh ctl share 6c1f0a9e2b7d4410 -note "Your script asked for .env, so it was blocked."
# https://shop.example.com/.tempeh/share/k9Vb2HfQx0LrT7wNpZcA1e
# summary detail, one view, until 2026-11-04 12:13:07 (id 7791c77099404489)
tempeh ctl shares                 # the links that still work, and how often they were opened
tempeh ctl shares rm 7791c77099404489
```

On the dashboard, the share button beside a trace's copy buttons does the
same (with `dashboard.actions`), and *configure* → *access* lists the
links and withdraws them.

| Option | Default | What it does |
|---|---|---|
| `-ttl` | `24h` | how long the link works, at most `share.max_ttl` (7 days) |
| `-views` | `1` | how often it can be opened, up to 100; `0`: as often as wanted until it expires. The dashboard offers once, 3 times, or until it expires |
| `-detail` | `summary` | or `technical` (see [below](#what-the-report-shows)) |
| `-note` | | up to 2000 characters, at the top of the report |
| `-limit` | `10000` | for several decisions: the newest this many, at most 10,000 |

### Several decisions in one link

Filter the decisions (a client, a network, a country, a path, a host, a
bot, an MCP call, a search), and the share button beside the search shares
what the list shows, as one report. It takes every decision the filter
picks in memory, the newest 10,000 at most.

```sh
tempeh ctl share -ip 203.0.113.7 -action block -note "Everything we refused of yours today."
tempeh ctl share -ip 2001:db8:1::/64 -action block      # a whole network: a household behind one prefix
tempeh ctl share -asn 64500 -path /login -limit 20
tempeh ctl share -bot ClaudeBot -verified no -status 4xx
```

The report says once what the decisions have in common: the client, the
rules with how often each applied, and what to do. Then each kind of
request gets a line. Requests with the same site, method and path, status,
result and reasons share one, with how often it came, from when to when,
from how many addresses, and the newest reference.

The most frequent lines come first, so a scanner's thousand tries are one
line. Up to 200 lines are kept, and the report says how many more kinds and
requests there were. The figures at the top count every decision.

### How a shared link works

#### Where it opens

The link goes to the site the request went to, at `/.tempeh/share/<token>`,
which every setup already sends to tempeh. It is answered before anything
about the request is judged: the person it is for may well be the client
that was refused, banned or not. Only a kernel block (`tempeh enforce`)
keeps them from it. Nobody opens more than 30 shared-link pages a minute,
or more at once than the per-client cap.

> [!WARNING]
> A link is made only for a site served here. A request to a name tempeh
> does not serve (one that got 421) gets no link: a link to that name would
> go to whoever registered it. With `hosts` empty every name is served, so
> look at the link's name before sending it.

#### How long it works

A link opens once by default (see `-views` above), until it expires: after
24 hours by default, at most `share.max_ttl` (7 days). Opening it takes a
click: link previews in chat apps and mail scanners that fetch every link
only see the button, so they do not use it up.

The report is a snapshot. It is made when the link is, and kept as it is:
the link shows no more than was shared, and works after the decision has
left the event log. tempeh keeps only the hash of the token, so the link is
in the answer to whoever made it and nowhere else.

#### In a chat preview

The preview shows the open page's heading and message from `pages`
(`share_title`, `share_message`), the site name and the logo, nothing of
the report.

The logo is served at `/.tempeh/share/logo`: tempeh's own as a PNG, or
yours as it is if it is a PNG, JPEG, GIF or WebP. An SVG logo or
`logo: none` gives a preview without an image, since chat apps don't show
SVG.

#### What the report shows

With `summary` (the default):

- when, the site, the method and path (query values left out), the status;
- the address with its last part masked (`203.0.113.x`, an IPv6 /48),
  country and network;
- what kind of client, a bot and whether it was verified;
- the rules that applied, in plain words, and what the visitor can do
  about it.

`technical` adds what someone debugging their client needs: the full
address, the query's parameter names, the score and the reason, the
user-agent, the JA4 and ALPN, the bot score, the signals (a user-agent the
TLS handshake does not match, missing browser headers) and the last
minute's counters.

Never in it: headers besides the user-agent, cookies, query values, the
body, rules in shadow, the rules' expressions and thresholds, other
clients and swarms, workers and upstreams.

#### The page around the report

The page wears the host's look from `pages` (colors, font, logo, site
name). Its heading, message and button before the report is opened, and
the page for a link that no longer works, are texts in `pages`
(`share_*`), in the visitor's language; the page editor previews them. The
report itself is English. The page has no script, a strict
Content-Security-Policy, `no-store` and `noindex`.

#### On record, on every worker

Making and withdrawing a link are in the audit stream like every admin
change; every view is too, with the client that opened it. A token nobody
made counts against the client like a blocked request.

Several workers share the links through the data volume (`shares.json`)
or Redis. With a file, two workers never both show the last view of a
link; across hosts, two views at the same moment may both get it.

```yaml
share:
  enabled: true     # read at startup
  max_ttl: 168h     # the longest a link may work; applies on reload
```

---

## Client signals

Rotating through residential addresses makes every address look new, and
copying a browser's User-Agent costs a scraper one line. Some things it
doesn't change as easily: the headers a browser always sends, its HTTP/2
stack, its own operating system's TCP stack, the round trip to where it
really is, and whether it waits when asked to. tempeh measures them and
leaves the verdict to rules.

| Signal | Fields | Default rule |
|---|---|---|
| [Headers a browser always sends](#headers-a-browser-always-sends) | `client.browser_gaps` | `browser-headers-missing` (20), `browser-headers-missing-several` (another 20) |
| [The HTTP/2 stack](#the-http2-stack) | `h2.*`, `client.ua_h2_mismatch` | `ua-h2-mismatch` (20, shadow) |
| [The HTTP/1.1 stack](#the-http11-stack) | `h1.*` | `browser-host-not-first` (20, shadow) |
| [Waiting when asked](#waiting-when-asked) | `client.early_retries_1m` | `ignores-retry-after` (30) |
| [The TCP SYN](#the-tcp-stack-and-the-round-trips) | `tcp.*`, `client.ua_os_mismatch` | `ua-os-mismatch` (20, shadow) |
| [The round trips](#the-tcp-stack-and-the-round-trips) | `tcp.rtt_ms`, `tls.rtt_ms`, `client.rtt_gap_ms` | `relayed-connection` (20, shadow) |

Rules in shadow mode only record what they would do: watch `tempeh ctl
events -action shadow` before you enforce them.

### Headers a browser always sends

Over HTTPS, Chrome, Edge, Firefox and Safari send `Sec-Fetch-Site` and
`Sec-Fetch-Mode` and accept `br`; Chromium browsers also send `Sec-CH-UA`.
`client.browser_gaps` lists what a request that claims such a browser
lacks: `sec-fetch`, `br`, `client-hints`.

The default rule `browser-headers-missing` scores 20 for one gap, and
`browser-headers-missing-several` another 20 for two or more. Together with
`ua-tls-mismatch` (40), a Python client with a Chrome User-Agent reaches
the block threshold.

- **Older versions are left out:** Chrome below 90, Firefox below 90 and
  Safari below 17 (an iPhone stuck on iOS 15) never get gaps. Chrome on
  iOS is Safari underneath and sends no client hints.
- **Only over HTTPS**, where browsers send them. Behind a reverse proxy
  that terminates TLS, tempeh knows the scheme from `X-Forwarded-Proto`
  of a trusted proxy (`proxy_set_header X-Forwarded-Proto $scheme;`).

### The HTTP/2 stack

This needs tempeh terminating TLS and the client speaking HTTP/2. Before
its first request, a client says on the connection which settings it
wants, how far it opens the connection's window and, for some, how its
streams depend on each other. Its first request then lists the
pseudo-headers (`:method`, `:authority`, `:scheme`, `:path`) and headers in
its own order. Browsers and libraries each do this their own way, and a
script that copies a browser's TLS handshake (curl-impersonate, uTLS) has
to copy this too.

**The fingerprint.** `h2.fingerprint` is the connection in the format of
Akamai's HTTP/2 fingerprint: settings | window update | priorities |
pseudo-header order. Chrome's is
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`, Go's
`2:0;4:4194304;5:1048576;6:10485760|1073741824|0|a,m,p,s`. Its parts are
separate fields:

| Field | What |
|---|---|
| `h2.settings` | the SETTINGS the client sent |
| `h2.window_update` | how far it opened the connection's window |
| `h2.priorities` | its PRIORITY frames |
| `h2.pseudo_order` | the order of the pseudo-headers (`m,a,s,p`) |
| `h2.header_order` | the header names of the connection's first request, in the order sent |

Every request on a connection carries the connection's values.

**The check.** `client.ua_h2_mismatch` is set when a browser User-Agent
names an engine that sends its pseudo-headers in another order:

| Engine | Orders it sends |
|---|---|
| Chromium | `m,a,s,p` or `m,s,a,p` |
| Firefox | `m,p,a,s` |
| WebKit (Safari, and every browser on iOS) | `m,s,p,a` or `m,s,a,p` |

Published fingerprints disagree on some of these, and an engine can change
its order in a release, so every order seen for an engine counts. Go, curl
and nghttp2 send orders no browser sends, and a Firefox User-Agent over
Chromium's stack gives itself away. The default rule `ua-h2-mismatch`
scores 20, in shadow mode, and the bot score gains 30.

**Where there is none:** behind a reverse proxy, a CDN or Caddy (TLS ends
there), and for HTTP/1.1. `h2.present` is false then, and the check does
not fire.

### The HTTP/1.1 stack

This needs the connection to come from the client itself, on either
listener, not through a trusted proxy. net/http keeps neither the order of
a request's headers nor how their names were written, so tempeh reads the
head of each connection's first request itself.

**The order.** `h1.header_order` lists the header names in the order and
the letter case they were sent (`Host`, `User-Agent`, `Accept`, ...; some
libraries write `user-agent`). `h1.fingerprint` is a short hash of it: the
same for every client of one HTTP stack, whatever address it comes from.
Every request on a connection carries the first one's. In a rule,
`h1.fingerprint == "…"` holds a scraper by its stack; the dashboard offers
it in *Make a rule from this*.

**Host first.** A user agent should send `Host` as its first header
(RFC 9110, 7.2), and browsers do; `h1.host_first` says whether this
connection did. The default rule `browser-host-not-first` scores 20, in
shadow mode, for a browser User-Agent that didn't.

**No engine check yet.** Unlike HTTP/2's pseudo-headers, the published
orders of browsers' HTTP/1.1 headers don't agree well enough to tell an
engine by them, so there is no `ua_h1_mismatch`.

**Where there is none:** HTTP/2, and through a reverse proxy in
`trusted_proxies` (the order is the proxy's). `h1.present` is false then. A
TCP load balancer with the PROXY protocol keeps the client's.

### Waiting when asked

A 429 or 503 with `Retry-After`, from the upstream or from tempeh, asks the
client to wait. `client.early_retries_1m` counts its requests in the last
minute that came before the wait was over (up to an hour).

`ignores-retry-after` scores 30 from more than 10, for verified crawlers
too: some of them ignore 429. People reloading a page now and then stay far
below that.

### The TCP stack and the round trips

This needs Linux, with tempeh accepting TCP itself on its HTTPS listener.

**The SYN.** tempeh keeps each client's SYN (`TCP_SAVE_SYN`) and reads its
initial TTL, window, TCP options and their order, MSS and window scale:
`tcp.fingerprint`, for example `64_64240_2-4-8-1-3_1460_7`. `tcp.ttl` is
the TTL the SYN arrived with, `tcp.hops` how many hops it took from the
initial TTL, and `tcp.mss` the MSS.

`tcp.os` names the stack it looks like: `linux` (Android and ChromeOS
too), `windows` or `darwin` (macOS and iOS), or `""`.
`client.ua_os_mismatch` is set when a browser User-Agent names another: a
Windows Chrome from a Linux server's stack.

**The round trips.** `tcp.rtt_ms` is the kernel's round-trip time to the
TCP peer, `tls.rtt_ms` how long the client took to answer tempeh's
handshake. For a client's own stack they are about equal.

A residential proxy ends TCP on the device it borrows and relays the bytes
to the scraper. The kernel then measures the short trip to the device, the
handshake the long one on to the scraper. `client.rtt_gap_ms` is the
difference.

**Default rules,** both in shadow mode, score 20 each:

- `ua-os-mismatch`;
- `relayed-connection`: a gap over 150 ms, and the TLS round trip more
  than three times the TCP one.

> [!CAUTION]
> Some mobile carriers relay TCP through their own proxies, and a VPN that
> ends TCP (rather than tunnelling packets) looks relayed too. Watch
> `tempeh ctl events -action shadow` before you enforce these two.

**Where there is none:** behind a reverse proxy or a CDN (TCP ends there),
behind a load balancer with the PROXY protocol (the SYN is the balancer's),
on plain HTTP, and on other systems than Linux. `tcp.present` is false
then, and the rules don't fire.

The fingerprint's format is tempeh's own. It records what p0f and JA4T
look at, without their exact formats.

---

## Swarms

A scraper behind a residential proxy pool sends a request or two from each
of thousands of addresses. No address ever crosses a per-client limit, and
blocking addresses or networks only moves it to the next ones. What gives it
away is that its clients look alike and behave alike, together.

tempeh groups each host's requests into swarms: clients with the same TLS
handshake (JA4), the same set of headers, the same browser family and the
same `Accept`, `Accept-Language` and `Accept-Encoding` values. Browsers keep
those stable, and scraping frameworks hard-code them.

Thousands of people on the same Chrome share a swarm too. What tells a
crawl apart from a crowd is how its requests behave:

| `swarm.` | Meaning | A crawl | People |
|---|---|---|---|
| `id` | the fingerprint (12 hex digits), the same on every worker | | |
| `rate_1m` | the swarm's requests to this host in the last minute | | |
| `ips_1m` | distinct clients (IPv6 per /64), estimated (about 6.5% off) | hundreds or more | |
| `uris_1m` | distinct paths with their query, estimated | | |
| `per_ip` | `rate_1m / ips_1m` | 1 to 3 | |
| `spread` | `uris_1m / rate_1m`: how many requests ask for something no other request asked for | close to 1 | low: a crowd reads the same pages |
| `cookieless` | share of requests without any cookie | close to 1 | lower once a site sets one |
| `refererless` | share of requests without a referer | close to 1 | low: people follow links |
| `cleared` | share of requests with a challenge clearance | 0 | |
| `returning` | share of requests with the visitor cookie tempeh gave that client (1 with `visitor_cookie` off) | close to 0 | high: people come back |
| `blocked` | share of requests tempeh blocked or challenged in the last minute | high once rules catch it | low |
| `penalty` | the reputation its clients earned, all together, decaying like a client's (`state.penalty_half_life`) | grows | 0 |
| `cost_1m` | what the swarm's requests cost in the last minute (see [Costs](#costs)) | | |

### The default swarm rules

All of them are in shadow mode until you enforce them.

| Rule | When | Does |
|---|---|---|
| `residential-swarm` | at least 200 clients in a minute that spread over the site without cookies or referers | challenge |
| `swarm-never-returns` | 100 or more clients in a minute that spread over the site and almost never come back (`swarm.returning < 0.05`) | challenge, but not a client that does come back |
| `swarm-reputation` | new members of a swarm that got more than half its requests refused | challenge, but not people of the swarm who came back before (`client.returning`) |

The clearance holds for one /24 (/64), so the swarm solves the proof of
work once per network: the more addresses it rents, the more it pays.
People in a matching swarm solve it once and are through.

```yaml
  - id: residential-swarm
    when: >
      swarm.ips_1m >= 200 && swarm.spread > 0.5 && swarm.cookieless > 0.9
      && swarm.refererless > 0.8 && !client.bot_verified && !mcp.endpoint
    action: challenge
    mode: shadow
```

### Coming back: the visitor cookie

Scrapers keep no state across addresses, people do. tempeh gives every
browser that loads a page a visitor cookie (`tempeh_visit`, or
`visitor_cookie.name`) and sees who sends it back: `client.returning` for
the request, `swarm.returning` for the swarm. A scraper that takes every
request through another address never shows a valid one, even if it keeps
a cookie jar.

- **No id in it:** only when it was issued, sealed with tempeh's key and
  bound to the client's network (/24, /64), TLS fingerprint, User-Agent
  and host, like the challenge's clearance. Two people in one network with
  the same browser get the same binding. The upstream never sees it.
- **Only page loads** get it (navigations, as for the error pages), and
  only responses a shared cache can't store (`Cache-Control` without
  `public` or `s-maxage`): a CDN in front keeps caching your pages.
- **Not in auth-request mode,** where the proxy answers the client.
- **Its name** follows the rules of the clearance's (see
  [Challenges](#challenges)) and must differ from it. A new name applies on
  reload, and every visitor counts as new once.

### A swarm's reputation

Each new address of a rotating scraper starts with a clean reputation; its
swarm doesn't. `swarm.blocked` is the share of the swarm's requests tempeh
blocked or challenged in the last minute, `swarm.penalty` what its clients
earned, decaying like their own. A swarm with a penalty stays in memory
while it is idle, so a scraper that pauses doesn't come back clean either.

```yaml
  - id: swarm-reputation
    when: >
      swarm.blocked > 0.5 && swarm.rate_1m >= 30 && swarm.ips_1m >= 10
      && !client.returning && !client.bot_verified && !mcp.endpoint
    action: challenge
    mode: shadow
```

### Networks

tempeh tracks an IPv6 client per /64, the unit a customer gets. But a
hosted server or a tunnel broker's customer often has a /48, which is
65 536 /64s, and each of them starts clean. A cloud does the same with
IPv4: it rents out addresses side by side, and a scraper that is refused
takes the next one. A scraper that looks like an ordinary Chrome hides in
that browser's big swarm. So tempeh also counts each client's network, on
every host:

| Client | Network |
|---|---|
| IPv6 | its /48 (`swarms.network_prefix`) |
| IPv4, in a hosting network | its /24 (`swarms.network_prefix_v4`) |
| IPv4, anywhere else | none: the address is the unit |

| Field | What |
|---|---|
| `client.net` | the network (`2001:db8:7::/48`, `192.0.2.0/24`), `""` for none |
| `client.net_rate_1m`, `client.net_clients_1m` | its requests and its clients (/64s, or addresses) in the last minute |
| `client.net_alike_rate_1m`, `client.net_alike_clients_1m` | the same for the clients that look like this one (the same swarm id) |
| `client.net_penalty` | what the network's clients earned, decaying like a client's own penalty. The next address a scraper takes meets it |

Two default rules, in shadow mode:

| Rule | When | Does |
|---|---|---|
| `network-rotation` | 8 or more clients of the network that look alike in a minute, in a hosting network or from a client that never came back | scores 30 |
| `network-reputation` | the network earned a penalty of 250 or more (ten blocked requests), 3 or more of its clients came in the last minute, and the client is new | challenge |

A network is a tier for abuse, not one customer. A company's network can
have many /64s with the same browser on every desk, and some providers
give each customer only a /64 out of a shared /48. That is why
`network-rotation` asks for a hosting network or a client without the
visitor cookie, and why both watch first.

**Why IPv4 only in hosting networks.** An internet provider's /24 is
hundreds of households, and behind carrier-grade NAT one address is many
of them already: counting them together would hold a neighbour's malware
against everyone. A cloud's /24 is servers. Which networks rent out
servers is `client.hosting`, from the ASN database (`geoip.asn_database`):
without it, no IPv4 client is counted in a network.

A cloud's /24 is still many customers, and VPN providers and cloud
desktops rent there too. Both rules can reach people:

| Rule | Who it can reach in a cloud's /24 |
|---|---|
| `network-reputation` | a new client in a range where one rented server probed for `.env` ten times: the 250 can come from one address, the 3 clients are any that came in the last minute |
| `network-rotation` | people who come back too, since every IPv4 network counted is a hosting one: eight users of one VPN exit or one company's cloud desktops with the same browser. It scores 30, below the tarpit's 50 on its own |

Verified bots are counted in no network: Googlebot neither lends Google's
ranges clients nor passes them a penalty. Watch both rules' hits in shadow
mode before you enforce them, and set `network_prefix_v4: 0` to count no
IPv4 network.

`swarms.network_prefix` takes 32 to 64 (`56` is closer to one home
customer), `network_prefix_v4` 16 to 31, or 0. Each network takes about
2 KB, up to `swarms.max_networks` (10 000, IPv6 and IPv4 together). With
`cluster.redis` the workers count together.

### Watching and banning swarms

<p align="center">
  <img src="./docs/dashboard-swarms.png" alt="The Swarms table in the dashboard: clients that look alike, grouped per host, with how many there are, how widely they crawl, and how much was refused" width="100%" />
</p>

The dashboard's *Swarms* table lists the swarms of the last minute with the
most clients; a click on one shows its decisions. Every decision records
its swarm (`swarm` in the trace and in `tempeh ctl why`), and the decisions
search finds a swarm id. `GET /v1/swarms` returns the same list.

`tempeh ctl swarms` lists them in the terminal, and `tempeh ctl ban
3fa9c1e07b2d@shop.example.com -ttl 1h` blocks a swarm on that host before
any rule runs; without `@host` the ban holds on every host. Swarm bans
apply on every worker, like the others, and the *Swarms* table marks a
banned swarm. They never reach the kernel blocklist: a swarm is not a set
of addresses.

> [!WARNING]
> A ban blocks everyone with the fingerprint, people included. Give it a
> TTL, and prefer the challenge rule for swarms that browsers could share.

### Where swarms fall short

- **Several workers.** Each worker counts what it sees. Behind a load
  balancer over n workers a swarm shows about 1/n of its clients on each,
  so lower `ips_1m` thresholds to match.
- **Behind a CDN** that terminates TLS, the JA4 is the CDN's (or missing)
  unless it forwards the client's (`ja4_header`). Swarms then rest on the
  headers alone and are coarser.
- **Bounded.** `swarms.max_tracked` (10,000, about 1 KB each) caps the
  memory. When it is full, idle swarms without a penalty go first, then
  the smallest: made-up fingerprints push out each other, not the swarm
  that matters.
- **What it doesn't stop.** A scraper that varies its headers request by
  request splits into many small swarms. A headless browser that keeps
  cookies, sends referers and stays on one address for a while looks like
  people. Swarms raise the bar for the common case: rented addresses and a
  fixed HTTP stack.

```yaml
swarms:
  enabled: true
  max_tracked: 10000
visitor_cookie:
  enabled: true
  max_age: 720h             # 30 days
  name: tempeh_visit        # its name; not the clearance's (challenge.cookie)
```

`swarms` is read at startup, with `network_prefix` (48), `network_prefix_v4`
(24) and `max_networks` (10000) beside the keys above; `visitor_cookie` applies on reload.

---

## Logins

Credential stuffing looks harmless one request at a time: valid forms,
different addresses, a password that is merely wrong. tempeh watches the
login itself:

```yaml
login:
  window: 10m
  endpoints:
    - path: /api/auth/login
      host: id.example.com
      account: email              # the field: "user.email" when nested
      failure_status: [401, 403]
      concurrency: 20             # logins at the upstream at once
    - path: /realms/main/login-actions/authenticate
      host: sso.example.com
      idp: keycloak               # its account field and how it answers a failed login
```

### What rules see of a login

Rules see the counts as `login.*` before the upstream hashes a password,
this attempt included:

| Variable | What it counts over the window |
|---|---|
| `login.attempt`, `login.endpoint` | this is a login, and where |
| `login.account_missing` | the endpoint names an account field and this request has none |
| `login.account_ambiguous` | it names the account twice, or only in the query beside a body: shaped to hide which one the app takes |
| `login.client_attempts`, `_failures`, `_accounts` | this client's tries, failures and distinct accounts |
| `login.account_failures`, `_clients` | this account's failures and distinct clients |
| `login.swarm_failures`, `_accounts` | the same for clients that look alike, however many addresses they rotate through |
| `login.global_attempts`, `_failures`, `_failure_percent` | everything at this endpoint |

`policies/default.yaml` has rules for these, in shadow. No signal is proof
by itself, and offices and mobile networks share addresses, so they add up
or ask for a challenge. Watch them, then enforce them under *Rules*.

**Accounts are pseudonyms:** an HMAC with `login.key` next to
`state.bans_file`. The name is not kept, in memory or in the event log, and
the password is never looked at. **Nobody is locked out for good:** counts
fade with the window.

### What a failed login is

By default a `401` or `403` (`failure_status`). Apps and identity providers
that answer a wrong password as they answer a right one need another sign,
and the four combine:

| Key | A login failed when |
|---|---|
| `failure_status` | its status is one of these (default `[401, 403]`) |
| `success_status` | its status is not one of these, and below 500 and not 429: a server error says nothing about the password |
| `failure_location` | a redirect's `Location` holds this text, as `/login?error` does |
| `failure_body` | the first 64 KiB of the answer hold this text (gzip and deflate are unpacked) |

For `failure_body` tempeh asks the upstream for an uncompressed answer, so a
client asking for Brotli can't hide its failures, and hands the answer on
whole. Only that endpoint's answers are read. A login tempeh refuses itself
counts by its status alone.

### Identity providers

`idp:` fills in an identity provider's account field and failed answer,
unless you set them. The path stays yours, as it names your realm or flow:

| `idp` | Path, for example | Account | A login failed when |
|---|---|---|---|
| `keycloak` | `/realms/<realm>/login-actions/authenticate` | `username` | the form comes back with `id="input-error"` |
| `authentik` | `/api/v3/flows/executor/<flow>` | `uid_field` | the answer carries `"response_errors"` |
| `adfs` | `/adfs/ls` | `UserName` | it is not a `302` |

They follow the stock login pages. A theme of your own, or a second factor
that answers in between, may differ: try one wrong password and look at the
trace (`tempeh ctl why <id>` or the dashboard says `login: …, failed`).

- Keycloak's password grant at its token endpoint answers `401` and needs no
  preset.
- Authentik asks for the password in a stage of its own unless the
  identification stage has a password field; only then does that request
  carry the account.

> [!NOTE]
> Entra ID, Okta and Google sign people in on their own servers, which
> tempeh never sees: they guard those themselves. What tempeh can watch is a
> login of your own: AD FS, Keycloak, Authentik, or an app's.

### How tempeh finds the account

The account is read as leniently as apps read it, or a client could hide it
from tempeh and still log in. tempeh reads form, multipart and JSON bodies up
to `limits.buffer_body`, gzip and deflate included, and the query.

- Form pairs split at `&` and `;`, and field names match without case.
- A field given twice counts as each of its values, so a decoy beside the
  real name doesn't hide it (`login.account_ambiguous`, rule
  `login-ambiguous-account`).
- A login counts for up to eight names. Beyond that the first and the last
  values are kept, which are the ones apps take (Go and Flask the first, PHP,
  Rails and Django the last), so more decoys can't push the real name out.
- A login where none of that finds the account sets `login.account_missing`
  (rule `login-no-account`, in shadow).

Paths match like lenient routers: `/Login`, `/login/` and
`/login;jsessionid=1` are `/login`. Set [`hosts`](#behind-your-reverse-proxy)
too, so the same path under another name can't reach the app unseen.

### Load, workers and history

- **`concurrency`** bounds the logins at the upstream, because each costs a
  password hash. Those over it get 429, so a flood can't take the server
  down.
- **Several workers** count each other's logins from the event logs.
- **Longer than the window:** the stats count each endpoint's tries, failed
  tries and the accounts of the failed ones (pseudonyms), per minute for
  `stats.retention` and per day after that. The dashboard's *Logins* panel
  shows them for its window (an hour, a day, all days), next to the accounts
  of the last `window`, which the rules judge by. `/v1/stats` has them as
  `logins`, `login_failures` and `login_accounts`.

---

## Costs

Two hundred requests a minute to a static page cost an upstream nothing;
two hundred blame views on a forge, searches through every filter
combination or report exports can take it down. tempeh puts a price on each
request, in **typical requests of its host**: 1 is what the host usually
takes, 20 a request that kept the upstream twenty times as long.

```yaml
costs:
  default: 1            # a request nothing is known about yet
  routes:
    - path: /search
      cost: 10
    - host: git.example.com
      path: /*/*/blame/**
      cost: 25
  learn: true
  max_routes: 5000      # learned routes kept; idle ones go after an hour
```

`costs.default` and `costs.routes` apply on reload; `learn` and
`max_routes` are read at startup.

### Fixed costs

For the routes you know are expensive, list them in `costs.routes`. The
first match wins. The path must start with `/` and is matched against the
normalized path: `*` stands for one segment (or part of one, as in
`*.php`), and a final `**` for any number of them (`**` only at the end).
`host` is optional; `*.example.com` includes the subdomains. A cost, like
`costs.default`, is between 1 and 1000.

### Learned costs

For everything else, tempeh measures how long the upstream takes to send
the response headers. It compares that with the host's typical time: the
median of the per-minute medians over the last hour.

- **Hard to game.** A crawl of expensive pages can't make itself typical
  unless it is most of the traffic for half an hour. A host that stays
  slow for good becomes typical within the hour.
- **Relative.** A slow forge and a fast static site use the same scale.
- **Capped** at 50. 5xx answers teach nothing.
- **Routes** are the path with its ids collapsed: numbers, commit hashes,
  UUIDs and tokens become `:id`, so `/alice/shop/blame/74b95be/go.mod` is
  the route `/alice/shop/blame/:id/go.mod`. Once a route has 20 answers
  (and its host 50), its learned cost is known before the request goes
  upstream.

> [!NOTE]
> Right after a start, until the first minute is complete, the current
> minute's median stands in: a flood that is already running then counts
> as typical for a while.

### Costs in rules

| Field | Meaning |
|---|---|
| `req.route` | the request's route |
| `req.cost` | what it is expected to cost: fixed, else learned for its route, else `costs.default` |
| `client.cost_1m` | what the client's requests cost in the last minute |
| `swarm.cost_1m` | the same for its [swarm](#swarms) |

A request counts its expected cost when it arrives, forwarded or not, and
whatever it cost beyond that once the upstream has answered. The default
rules, both in shadow mode:

```yaml
  - id: expensive-client          # tarpit
    when: >
      client.cost_1m > 600 && client.cost_1m > 2 * client.rate_1m
      && !client.bot_verified && !mcp.endpoint

  - id: expensive-swarm           # challenge
    when: >
      swarm.cost_1m > 3000 && swarm.cost_1m > 2 * swarm.rate_1m && swarm.ips_1m >= 20
      && swarm.spread > 0.5 && swarm.cookieless > 0.9 && swarm.refererless > 0.8
      && !client.bot_verified && !mcp.endpoint
```

The `2 * rate_1m` condition leaves many cheap requests to the rate rules:
these two are about clients whose requests are expensive.

### Watching costs

The dashboard's *Expensive routes* table lists the learned routes that take
longest compared with their host, with the typical times; a click shows a
route's decisions. The trace and `tempeh ctl why` show what a request was
expected to cost and what it spent. `GET /v1/costs` returns the same list.

- **Several workers** learn on their own and come to the same costs; budgets
  count per worker, like [swarms](#swarms).
- **Bounded.** At most 1,000 hosts and `costs.max_routes` routes are learned.
  Made-up paths fill the table only until it is full, and routes nobody
  asked for in an hour make room.

---

## Countries (GeoIP)

tempeh can tag every request with the client's country, as an ISO 3166-1
alpha-2 code in `client.country`. It is used in four places:

- **Policies:** see the examples below.
- **Events:** the `?country=` filter of the events API.
- **Stats:** a `countries` top-N table, also on `/metrics` as
  `tempeh_top_requests{dimension="countries"}`, and every country seen in
  `countries`.
- **[Dashboard](#built-in-dashboard):** flags, a list of countries you can
  filter by, and the overview's world map.

There are two sources. Set either or both: when a trusted proxy sent the
header, it wins, and the database covers the rest. Both settings are read
at startup.

### Behind Cloudflare or another CDN: the header

```yaml
trusted_proxies: ["172.30.0.10"]   # the proxy that passes the header on
geoip:
  header: CF-IPCountry             # CloudFront: CloudFront-Viewer-Country
```

- **Trusted proxies only.** The header is read only from `trusted_proxies`.
  A client that talks to tempeh directly can't choose its country this way.
- **Special values.** Cloudflare's `XX` (unknown) is ignored. `T1` (Tor) is
  kept.

> [!IMPORTANT]
> Lock the origin to the CDN. The value is only as trustworthy as that: if
> anyone can reach your server directly, past the CDN, they can send the
> header themselves.

### Everyone else: a country database

```yaml
geoip:
  database: /data/dbip-country-lite.mmdb
```

```sh
docker compose exec tempeh-a tempeh geoip sync   # one worker is enough: they share /data
```

`tempeh geoip sync` downloads DB-IP's free *IP to Country Lite* database
for the current month, about 8 MB, IPv4 and IPv6. Early in a month, before
the new file is out, it falls back to the previous month's. It checks that
the download is a valid database, then replaces the file in one step.

Every running worker picks it up within a minute, or at once on
`tempeh ctl reload` or `SIGHUP`, without a restart. A broken file is
rejected and the previous one stays in use. A file that doesn't exist yet
only logs a warning, so you can set the path first and sync afterwards.

DB-IP publishes a new file at the start of each month. A cron job on the
host keeps it current:

```cron
# /etc/cron.d/tempeh-geoip
0 4 3 * * root docker compose -f /opt/tempeh/compose.yml exec -T tempeh-a tempeh geoip sync
```

The same command also fetches DB-IP's network database, to
`/data/dbip-asn-lite.mmdb` (`-asn-dest` for another file; empty for none).
Point `geoip.asn_database` at it for `client.asn`, `client.as_org` and
`client.hosting`; it is picked up the same way:

```yaml
geoip:
  database: /data/dbip-country-lite.mmdb
  asn_database: /data/dbip-asn-lite.mmdb
```

- **Other databases.** `-url` takes any `.mmdb` or `.mmdb.gz` URL, such as
  a mirror. Country and city databases both work. With `-url`, only that
  one file is fetched.
- **MaxMind GeoLite2.** It needs a free account and a license key. Fetch it
  with MaxMind's `geoipupdate` and point `geoip.database` at the file;
  tempeh picks up updates the same way.
- **Without Docker:**
  `tempeh geoip sync -dest /var/lib/tempeh/dbip-country-lite.mmdb`.
- **Attribution.** DB-IP's Lite data is CC BY 4.0. If you show it publicly,
  credit "IP Geolocation by DB-IP".

### Using countries in policies

```yaml
rules:
  - id: unexpected-country-on-admin
    title: Admin area from outside the usual countries
    when: req.path_normalized.startsWith("/admin") && client.country != "" && !(client.country in ["DE", "AT", "CH"])
    score: 40
  - id: tor-exit
    when: client.country == "T1" && !client.onion
    score: 20
```

`T1` is Cloudflare's code for Tor. tempeh also gives it to visitors of an
[onion service](#onion-services-tor), with `client.onion`. Hence the
`!client.onion` above: Tor is the only way to reach an onion service, so
it says nothing about the visitor there. The admin rule above also scores
onion visitors, since `T1` is not in its list.

> [!TIP]
> A country is a weak signal. VPNs, mobile carriers and anycast addresses
> land in surprising places: DB-IP puts 1.1.1.1 in Australia. Prefer
> `score` to an outright `block`, and leave `client.country == ""` alone,
> because a missing country is not evidence of anything.

---

## Kernel blocking

Without an enforcer, a blocked client still costs a TCP handshake, a TLS
handshake and an HTTP parse on every attempt. With **`tempeh enforce`**
running, repeat offenders are dropped by the Linux kernel (nftables) before
any of that.

```sh
docker compose --profile kernel up -d --build     # Linux host: adds the enforcer container
docker compose exec tempeh-a tempeh ctl blocklist # what tempeh-a has dropped in the kernel
sudo nft list table inet tempeh                   # the rules, with drop counters
```

Without Docker, run `sudo tempeh enforce -ports 80,443 -token-file /path/read.token`.
`-dry-run` prints the nftables script instead of applying it.

### What goes to the kernel

- **IP and CIDR bans,** with `kernel.include_bans` (on by default). JA4 and
  swarm bans can't be enforced at packet level.
- **Clients whose reputation reaches `kernel.escalate_penalty`** (default
  300; 0 turns escalation off). They stay blocked for `kernel.escalate_ttl`
  (10 min). Each blocked request adds 25, so a client gets there after
  about a dozen blocked attempts in a short time.

**Only direct peers are escalated.** Their address is proven by the TCP
handshake, so this can't be used to block someone else's address with
spoofed packets. Addresses learned from `X-Forwarded-For` are never
escalated: behind a CDN or load balancer the packets come from the proxy,
and a kernel block would hit everyone. An address from the PROXY protocol
counts as a direct peer: the balancer saw the handshake, and when it runs
on the same host the packets come from that address.

**Private ranges are never escalated by default**
(`kernel.never_escalate`: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).
That is where load balancers live, and one missing from `trusted_proxies`
would otherwise get dropped, taking every client behind it along. Bans
still apply there.

> [!TIP]
> tempeh logs a warning (once per peer) and counts
> `tempeh_untrusted_forwarded_total` when an untrusted peer sends
> `X-Forwarded-For`. That is the typical sign of a proxy missing from
> `trusted_proxies`.

| Key | Default | What it does |
|---|---|---|
| `kernel.escalate_penalty` | `300` | the reputation that sends a client to the kernel; 0 disables |
| `kernel.escalate_ttl` | `10m` | how long an escalated client stays dropped |
| `kernel.max_entries` | `100000` | entries in the blocklist; when it is full, expired ones go, else the one that expires soonest |
| `kernel.include_bans` | `true` | also drop ip and cidr bans; applies on reload |
| `kernel.never_escalate` | the private ranges above | never escalated or offender-banned; nor an IPv6 client whose /64 holds one |

### How the enforcer runs

**Privileges stay separate.** tempeh stays unprivileged. The enforcer is
the same binary in its own container. It has only `CAP_NET_ADMIN` and host
networking, and reads the blocklist with the read-only token. It
long-polls `GET /v1/blocklist`, so a new block is in the kernel within
milliseconds.

**Several workers.** The enforcer follows every worker's blocklist
(`-url http://127.0.0.1:9000,http://127.0.0.1:9001` in `compose.yml`) and
drops what any of them blocks. A worker that can't be reached keeps its
entries for two minutes, long enough for a restart. With `cluster.redis`, a
worker answers `GET /v1/blocklist` with 503 until it has read the shared
list once, for up to 30 seconds: just started, it knows only its own
escalations, and the enforcer would lift the others'. Meanwhile the
enforcer keeps the list it had. If Redis does not answer by then, the
worker gives its own list. What a worker takes from the shared list it
takes as it would escalate itself: nothing of its `kernel.never_escalate`
(a worker on an older config), and nothing that expires more than twice
`escalate_ttl` from now, or 24 hours if that is longer. An unblock on any
worker removes an entry for all of them, also one it does not enforce
itself.

**Fail-safe.** Every kernel entry has a timeout; permanent bans are
refreshed every minute, with an `-max-ttl` of 1 h. If tempeh or the
enforcer stops, blocks expire on their own instead of locking people out
forever. The enforcer removes its table on shutdown (`-keep` to retain it).

**Scoped.**

- Only the given ports are dropped (`-ports 8080,8443`), TCP and UDP, so
  HTTP/3 (QUIC) on the same port is covered and SSH and other services
  keep working.
- Loopback and link-local can never be blocked. `-never` protects more
  ranges, such as your office or monitoring.
- Ranges broader than /16 (IPv4) or /32 (IPv6) are refused.

| Option | Default | What it does |
|---|---|---|
| `-ports` | (required) | the ports to protect, TCP and UDP: `80,443`. `all` blocks every port, SSH included |
| `-url` | `TEMPEH_ADMIN_URL`, else `http://127.0.0.1:9000` | the admin API; several workers' URLs separated by commas |
| `-token`, `-token-file` | `TEMPEH_READ_TOKEN`, `/data/read.token` | a read (or admin) token |
| `-never` | | more prefixes never to block, separated by commas |
| `-max-entries` | `100000` | the most ranges in the kernel |
| `-max-ttl` | `1h` | the longest timeout of an element |
| `-table` | `tempeh` | the nftables table (inet family) |
| `-nft` | `nft` | the nft binary |
| `-keep` | off | keep the table (and its blocks, until they time out) on exit |
| `-dry-run` | off | print the nft scripts instead of applying them |

**How it works:** one table `inet tempeh` holds two interval sets with
per-element timeouts and a `prerouting` chain at priority `raw` (-300).
That is ahead of connection tracking and Docker's port mapping, so it also
works for published container ports. Updates are atomic `nft -f`
transactions.

**Unblocking:** `tempeh ctl unblock <ip>` removes an escalated client and
resets its reputation. Bans are removed with `tempeh ctl unban <id>`.

---

## Alerts (Apprise)

tempeh sends alerts through [Apprise](https://github.com/caronc/apprise-api),
so any of its ~100 services works: Discord, Slack, Telegram, ntfy, Matrix,
Gotify, Pushover, email and more. tempeh only talks to apprise-api over HTTP:
the one in `compose.yml.example` (`caronc/apprise:2.1.0`, profile `notify`)
or one of your own, elsewhere.

```sh
docker compose --profile notify up -d --build
```

Then tell tempeh where it is and where messages go, in one of three places.

**On the dashboard** (admins): *configure* → *integrations* → *Alerts*
takes:

- the server (`http://apprise:8000`);
- the destinations (one Apprise URL a line, such as
  `ntfy://ntfy.sh/my-topic`), or a saved configuration's key and tag;
- which events to send, how long to gather them, and the attack threshold.

*send a test* sends one message at once and says whether Apprise took it.
A change takes effect at once, on every worker.

The server, the destinations and the key can hold passwords and tokens, so
the dashboard keeps them as secrets: in `secrets.json` in the data
directory, readable by tempeh alone (0600), and with `cluster.redis` in a
table every worker reads. They are never in tempeh.yaml and never shown
again (the page says *set here* and how many destinations). The audit log
names only the fields changed and the server's host. The rest goes into
tempeh.yaml where tempeh may [write it](#written-into-tempehyaml).

**In the environment,** which wins over both; the dashboard says so and
leaves it alone:

```sh
# .env next to compose.yml
TEMPEH_APPRISE_URL=http://apprise:8000
APPRISE_URLS=discord://webhook_id/webhook_token ntfy://ntfy.sh/my-topic   # for the apprise service
# or TEMPEH_APPRISE_URLS=... to have tempeh send the destinations itself
```

**In tempeh.yaml,** under `notify` (taken up on reload):

```yaml
notify:
  apprise_url: http://apprise:8000
  urls: []                 # or the server's own (APPRISE_STATELESS_URLS)
  events: [escalation, attack, bypass, reload_error, sigma_sync]   # also: ban
  batch: 30s
  attack_blocks_per_min: 300
```

| Key | Default | What it does |
|---|---|---|
| `apprise_url` | | the apprise-api server; empty: no alerts |
| `urls` | `[]` | stateless: the Apprise URLs to send to |
| `key` | | a saved apprise-api configuration (`POST /notify/<key>`), instead of `urls` |
| `tag` | | with `key`: only its destinations with this tag |
| `events` | all but `ban` | the events to send (table below) |
| `batch` | `30s` | one message per window, however many events |
| `attack_blocks_per_min` | `300` | blocked requests a minute that start an attack |
| `timeout` | `10s` | per delivery |

tempeh never sends to the cloud's instance metadata or link-local
addresses, whoever set the server; an Apprise server on the same host
(loopback) is fine.

### What is sent

| Event | When |
|---|---|
| `escalation` | a client was added to the kernel blocklist (with its last request, client type, JA4), or a repeat offender was banned |
| `attack` | blocked requests per minute exceeded `notify.attack_blocks_per_min` (with top clients, rules and paths), and again when it ended: after 5 minutes in a row at no more than half of it |
| `bypass` | protection was turned off or back on, or everyone is challenged |
| `reload_error` | a config or rule reload failed; the previous rules stay active |
| `sigma_sync` | `sigma.sync` brought new, changed or removed rules (ids and titles, and how to enforce them) |
| `mcp` | an [MCP client](#mcp-access-to-tempeh) banned, unbanned, forgave or challenged everyone, or showed a code or refresh token that was used before (the grant ended) |
| `ban` | a ban was added on the dashboard, through the API or with `tempeh ctl ban` (off by default) |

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

**Batching.** Events within `notify.batch` (30 s) are sent as one message,
so a large attack produces a few alerts, not thousands.

**Safe with attacker-controlled text.** Alerts contain only what tempeh
derived itself: client category and family, rule ids, reputation and the
request id (`tempeh ctl why <id>` shows the rest). The only exception is
the request path, reduced to ordinary path characters. User-Agents and
query strings are never included: they may be chosen to phish you or may
carry secrets. Link markup, auto-linkable URLs and domains, and `@`
mentions are defused, because chat services render even plain text.

**Delivery.** It never blocks request handling. A failed delivery is
retried once on network errors and 5xx. It is not retried on 424 (partial
delivery), so you don't get duplicates. Counts appear in
`tempeh_notifications_{sent,failed,dropped}_total`, and on the dashboard
with when the last message went out and why the last one failed.

---

## Log shipping (syslog, GELF, Loki)

tempeh can send what it does straight to your logging system, with no
collector in between. Each output picks the streams it wants:

| Stream | What | Typical use |
| --- | --- | --- |
| `events` | one record per request decision: client, request, action, score, matched rules, JA4 | SIEM correlation, dashboards, hunting |
| `audit` | who changed what, what was refused, sign-ins, what tempeh did by itself (see below) | who changed what, and when |
| `app` | tempeh's own log: startup, rule loading, reload failures, upstream errors | operations |

The `audit` stream holds:

- every change through the admin API or the dashboard: bans, unbans,
  bypasses, rule modes, rules, Sigma uploads and syncs with the rules they
  changed, hosts, routes, tokens, shared links, reloads. Each with who made
  it (user or token, and role), peer address and result, even when the
  change failed or broke half way;
- refused attempts: a missing or wrong token, a role too small for the
  change;
- sign-ins and sign-outs;
- what tempeh did by itself: repeat offenders banned, kernel escalations,
  responses withheld, scheduled Sigma syncs that changed the rules, reloads
  for `SIGHUP` or a changed file;
- shared links opened.

Each record has `actor`, `actor_type`, `audit_kind` and `outcome` (see
[Audit log](#audit-log)).

```yaml
logging:
  outputs:
    - name: rsyslog
      type: syslog                 # RFC 5424 (format: rfc3164 for older daemons)
      url: tls://syslog.internal:6514
      tls: {ca: /etc/tempeh/syslog-ca.pem}
    - name: graylog
      type: gelf
      url: udp://graylog:12201
      streams: [events, audit]
      events: blocked              # notable (default) | blocked | all
    - name: loki
      type: loki
      url: http://loki:3100
      labels: {env: prod}
```

All options, with defaults, are in the `logging` section of
[`deploy/tempeh.yaml`](deploy/tempeh.yaml). Outputs are read at startup: a
reload that finds `logging` changed says so (`tempeh ctl reload`, the
dashboard and the log) and leaves the running outputs as they are.

### Output types

| Type | Transports | Format |
| --- | --- | --- |
| `syslog` | `udp://`, `tcp://`, `tls://`, `unix:///dev/log` | RFC 5424 with the stream as MSGID, or RFC 3164; the record as JSON |
| `gelf` | `udp://` (gzip, chunked), `tcp://`, `tls://`, `http(s)://` | GELF 1.1: syslog severity as `level`, every field as `_field` (Graylog, Logstash, Fluent Bit, Vector) |
| `json` | `udp://`, `tcp://`, `tls://` (one object per line), `http(s)://` (NDJSON batches) | Vector, Fluent Bit, Logstash, OpenObserve, anything that reads JSON lines |
| `loki` | `http(s)://` | Loki push API; the record as a JSON line (`\| json` in LogQL) |

**syslog** uses octet-counting framing on TCP and TLS (`framing: newline`
for older receivers), the facility is configurable, and `cee: true` adds
rsyslog's `@cee:` cookie before the JSON.

**loki** sets the labels `app`, `stream`, `level`, `action` (events) and
your static labels. A URL without a path gets `/loki/api/v1/push`.

### Output options

Every output takes `name`, `type` and `url`. The `name` is the metrics
label and the name in the log; it defaults to the type (`gelf-2` for a
second one) and may hold letters, digits, `.`, `_` and `-`. Credentials in
the URL only work for `http(s)://`.

| Key | For | Default | What it does |
|---|---|---|---|
| `streams` | all | all three | `events`, `audit`, `app` |
| `events` | all | `notable` | which decisions (below) |
| `level` | all | `info` | the lowest level of `app` records |
| `include_headers` | all | off | the redacted request headers in event records |
| `include_event` | gelf, json, loki | off | the whole decision as `full_message` |
| `queue` | all | `10000` | records held in memory while the destination is slow or down |
| `timeout` | all | `10s` | per write or HTTP request |
| `spool_mb` | all | `0` | a queue on disk, up to this many MB (see [the spool](#spooling-to-disk)) |
| `tls` | `tls://`, `https://` | system roots | `ca`, `server_name`, and `cert` with `key` for mutual TLS |
| `format` | syslog | `rfc5424` | or `rfc3164` |
| `framing` | syslog over TCP, TLS | `octet-counting` (`newline` with rfc3164) | or `newline` |
| `facility` | syslog | `local0` | |
| `app_name` | syslog | `tempeh` | |
| `hostname` | syslog, gelf | the host's name | also GELF's `host` |
| `cee` | syslog | off | `@cee: ` before the JSON (rsyslog's mmjsonparse) |
| `max_size` | syslog, json over UDP | `8192` | longer records are shortened |
| `compress` | gelf over UDP | `gzip` | `zlib` or `none` |
| `chunk_size` | gelf over UDP | `1420` | 512 to 65000; 1420 fits a 1500-byte MTU |
| `headers` | HTTP | | values may be `env:NAME` or `file:/path` |
| `labels` | loki | | static labels |
| `tenant` | loki | | `X-Scope-OrgID` for a multi-tenant Loki |
| `batch_size` | HTTP | `500` | records per request; GELF over HTTP sends one |
| `batch_wait` | HTTP | `1s` | the longest a batch waits to fill |

Which decisions an output ships (`events`):

| `events` | Ships |
|---|---|
| `notable` (default) | anything a rule matched, a shadow rule would act on, or a ban applied to; every decision that is not a plain allow |
| `blocked` | blocked, tarpitted or sent into the [labyrinth](#labyrinth) |
| `all` | every request |

`logging.level` (`info`) and `logging.format` (`json`, or `text`) are for
tempeh's own log on stderr.

### What a decision record holds

An event record, as a JSON line:

```json
{"time":"2026-10-25T20:08:00.447Z","stream":"events","level":"warning",
 "msg":"block GET example.com/.env 403 score=90 rules=sensitive-files",
 "request_id":"e550382be8b62c88","client_ip":"198.51.100.7","method":"GET","scheme":"https",
 "http_host":"example.com","path":"/.env","proto":"HTTP/2.0","status":403,"action":"block",
 "score":90,"reason":"sensitive-files","rules":["sensitive-files"],"category":"tool",
 "ua_family":"curl","user_agent":"curl/8.5","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1",
 "tls_version":"1.3","country":"AT","asn":64500,"reputation":25,"rate_1m":3,"duration_ms":0.22}
```

Besides these, where they apply:

| Fields | When |
|---|---|
| `query` | the request had a query (redacted) |
| `bot`, `bot_verified`, `bot_verifiable` | a client that claims to be a bot |
| `backend` | the route that took it |
| `api`, `api_operation`, `api_unknown` | an API |
| `mcp_endpoint` | an MCP endpoint |
| `ban` | a ban applied |
| `shadow_action`, `shadow_score` | a shadow rule would have decided otherwise |
| `sni` | the server name of the TLS handshake |
| `node` | the worker |
| `headers` | with `include_headers: true` |
| `greynoise`, `greynoise_noise`, `greynoise_riot`, `greynoise_name` | a client [GreyNoise](#greynoise) looked up (below) |
| `lookup_<service>`, `lookup_<service>_<field>` | a client a service's [lookup](#lookups) asked about (below) |

GreyNoise's fields appear only for a client it looked up, so a tempeh
without it ships no such fields. `greynoise` is `malicious`, `benign`,
`unknown`, or `not_seen` for an address GreyNoise has not seen.
`greynoise_noise` and `greynoise_riot` are `true` or `false`, for one it
has seen. `greynoise_name` is who it says the address is.

A lookup's fields appear the same way: only for a client that service
asked about. `lookup_abuseipdb` is `found` or `not_found`, and only a found
address brings the fields, such as `lookup_abuseipdb_score` or
`lookup_internetdb_ports`. A 0 or `false` is shipped, being an answer; an
empty text or list is left out. JSON lines and Loki keep the types, lists
as arrays. GELF sends bools as `true` or `false` and lists joined by
commas, so read back without `full_message` an item holding a comma comes
back as two. A float is written with a decimal point (`3.0`), so a log
system that maps a field by its first value maps it as a float; one beyond
what a 32-bit float holds is left out, as an index that mapped the field
so would refuse the record.

> [!TIP]
> With Elasticsearch or OpenSearch, map `lookup_*` text as `keyword` with a
> dynamic template. A date-like text (`lookup_abuseipdb_last_reported`) is
> otherwise taken for a date, and a record with another value in it is
> refused whole.

**Levels.** Requests blocked, tarpitted or sent into the labyrinth are
`warning`. Requests that matched a rule but passed, or would be blocked by
a shadow rule, are `notice`. Plain allows are `info`. App records ship
from the output's `level` up (default `info`).

### Delivery and safety

**Never in the way.** Every output has its own queue (`queue`, 10 000
records) and goroutine. A slow or unreachable destination costs dropped
records, never request latency. tempeh reconnects with backoff and logs
only when an output starts failing and when it recovers. Without a spool,
delivery is at most once. Counters:
`tempeh_log_records_total{output,result="sent|failed|dropped"}` and
`tempeh_log_output_up`.

**Same privacy rules as the event log.** Records are built after
redaction, so credentials in headers, cookie values and secret query
parameters never leave tempeh. Request headers are only included with
`include_headers: true`. The whole decision (as `full_message`) goes only
with `include_event: true` on a GELF, JSON or Loki output, for [older
decisions read back](#older-decisions-from-the-log-system). JSON encoding
keeps client-controlled values from forging extra syslog lines or GELF
messages.

**Secrets.** HTTP header values can be `env:NAME` or `file:/path`
(`headers: {Authorization: "env:LOKI_TOKEN"}`), so tokens stay out of the
config file. Credentials in the URL are hidden in tempeh's own log, and
redirects are never followed.

**Large records over UDP.** Syslog and JSON over UDP shorten records that
exceed `max_size` (8 KiB) to stay one valid JSON datagram. GELF over UDP is
chunked instead (`chunk_size`, 1420 bytes). Prefer TCP or TLS when
completeness matters.

### Spooling to disk

The queue lives in memory: without a spool, an outage longer than the
queue lasts drops records, and a restart or a crash loses what was queued.
With `spool_mb` an output writes its records to disk first and sends them
from there. A record is forgotten only once it was delivered, or refused
for good (an HTTP 4xx, a message too big for UDP).

```yaml
logging:
  outputs:
    - name: loki
      type: loki
      url: http://loki:3100
      spool_mb: 256
```

**Where.** In `logging.spool_dir`, by default `logspool` next to
`state.bans_file` (`/data/logspool` in the image), with a directory per
output, and per worker with `cluster.node`. Keep it on the `/data` volume,
or a restart starts it empty.

**While the destination is down,** tempeh tries again with backoff (up to
30 seconds between tries) and sends the oldest first. Nothing counts as
failed; `tempeh ctl status` says how many records wait and how much of the
spool they take.

**When it is full,** the oldest records go, counted as dropped. A decision
takes about 0.5 to 1 KB (more with `include_headers`), so 256 MB holds a
few hundred thousand.

**After a restart** the records still on disk are sent first, then the new
ones. tempeh waits up to 5 seconds at shutdown to deliver; what is left
stays for the next start.

**Cost.** Every record is written to disk once and read back once, from
the page cache. Decisions are shipped as `events: notable` by default,
which keeps that small. With `events: all` on a busy site, check that the
disk keeps up.

**Counters:** `tempeh_log_spool_records{output}` (waiting) and
`tempeh_log_spool_bytes{output}`.

<details>
<summary>At least once: what can come twice, or still be lost</summary>

What was sent just before a failure can come twice, and so can up to a
second's records after tempeh crashed. A crash loses only the records not
written yet, which happens as they come.

Over TCP and TLS, a record the operating system took shortly before the
connection broke can still be lost, as syslog over TCP has no
acknowledgement. HTTP outputs (Loki, JSON over HTTP, GELF over HTTP)
confirm every batch.

Loki takes a stream's records out of order only within a window, about an
hour by default. The spool sends in order, so this matters only where
several workers send the same streams: after a long outage, a worker's
oldest records can be refused, counted as failed.

</details>

### When nothing arrives

```sh
tempeh ctl status      # every output: delivering, FAILING or nothing delivered yet; sent, failed, dropped; the spool; the last error
tempeh ctl logs test   # sends each output a record "tempeh log output test" and says whether it got there
```

The last error names the cause: a name the container cannot resolve, a
refused or timed-out connection, a TLS failure, an HTTP status. URLs are
shown without credentials and query, where API keys go.

An output that is delivering but shows nothing in your log system most
likely gets filtered there (a Graylog input of another type or port, a
stream rule). `tempeh_log_records_total` and `tempeh_log_output_up` on
`/metrics` say the same for alerting.

### Older decisions from the log system

The dashboard, `/v1/events` and `ctl events` show the decisions in memory:
the last `events.ring` (10 000) per worker, on a busy site minutes to
hours. tempeh keeps no more than that, in memory or anywhere, however
large the site.

With `events.history` it reads older ones back from the log system an
output sends them to, when someone pages past the ring. tempeh is no part
of that system: it reads with the system's own search API, with
credentials you give it for that and nothing else.

| `from` | It searches | Sent there by | Signs in with |
|---|---|---|---|
| `graylog` | `POST /api/search/messages` (Graylog 6 and 7) | a `gelf` output | an access token |
| `loki` | `GET /loki/api/v1/query_range` | a `loki` output | none, a bearer token, or `user` and its password; `tenant` for `X-Scope-OrgID` |
| `opensearch` | `POST /{index}/_search` | a `json` output, through Vector, Fluent Bit, Logstash or Data Prepper; or Graylog's own index | none, `user` and its password, or a bearer token |
| `elasticsearch` | `POST /{index}/_search` (7.10 and later) | the same | none, `user` and its password, or an API key |

Vector, Fluent Bit, rsyslog and Logstash keep nothing themselves: tempeh
reads the decisions back from where they write them, an index or Loki.

#### The history settings

| Key | For | Default | What it does |
|---|---|---|---|
| `from` | | `""` (off) | `graylog`, `loki`, `opensearch` or `elasticsearch` |
| `url` | | | the log system's API |
| `token` | | | `env:NAME` or `file:/path`, never the token itself: the token, or with `user` its password |
| `user` | loki, opensearch, elasticsearch | | basic auth, with `token` as the password |
| `streams` | graylog | every stream the token reads | the stream ids with tempeh's events |
| `tenant` | loki | | the `loki` output's tenant |
| `labels` | loki | | the `loki` output's static labels |
| `index` | opensearch, elasticsearch | | the index, a pattern or a list of them |
| `time_field` | opensearch, elasticsearch | `@timestamp` | the date field the decisions are sorted by |
| `max_age` | | `720h` | how far back a search reaches (30 days) |
| `timeout` | | `10s` | per search |
| `tls_verify` | | `full` | `ignore_expiry`, or `off` |
| `ca_file` | | | your own CA |

tempeh refuses a key that only another log system reads (`index` for Loki,
`streams` for OpenSearch), so a setting that would go unused does not look
like it works.

#### History examples

Graylog:

```yaml
events:
  history:
    from: graylog
    url: https://graylog.example.com      # Graylog's web interface and API
    token: env:TEMPEH_GRAYLOG_TOKEN       # or file:/path; never the token itself
    # streams: [65a1f0c2e4b0a1b2c3d4e5f6] # the stream with tempeh's events; none: every one the token reads
    # max_age: 720h                       # how far back a search reaches (30 days)
    # timeout: 10s
    # tls_verify: full                    # ignore_expiry, or off for https://graylog on an internal network
    # ca_file: /etc/tempeh/graylog-ca.pem
logging:
  outputs:
    - name: graylog
      type: gelf
      url: tcp://graylog:12201
      events: notable
      include_event: true                 # optional: the whole decision, so older ones keep their trace
```

Loki, with the labels the `loki` output sets:

```yaml
events:
  history:
    from: loki
    url: http://loki:3100                 # or the gateway in front of it, with a path
    # token: env:LOKI_TOKEN               # a bearer token; with user: the password
    # user: tempeh
    # tenant: team-a                      # the loki output's tenant (X-Scope-OrgID)
    labels: {env: prod}                   # the loki output's static labels, if it has any
logging:
  outputs:
    - name: loki
      type: loki
      url: http://loki:3100
      labels: {env: prod}
      include_event: true
```

OpenSearch or Elasticsearch, with Vector writing the JSON lines into a
daily index:

```yaml
events:
  history:
    from: opensearch                      # or elasticsearch
    url: https://opensearch:9200
    index: logs-tempeh-*                  # the index, a pattern or a list of them: logs-*,graylog_*
    time_field: "@timestamp"              # the date field the decisions are sorted by (the default)
    user: tempeh                          # with token: its password
    token: env:OPENSEARCH_PASSWORD
logging:
  outputs:
    - name: vector
      type: json
      url: http://vector:8687
      events: all
      include_event: true
```

```yaml
# vector.yaml
sources:
  tempeh:
    type: http_server
    address: 0.0.0.0:8687
    path_key: vector_path                 # Vector's own "path" would overwrite the decision's
    decoding: {codec: json}
    framing: {method: newline_delimited}
transforms:
  stamp:
    type: remap
    inputs: [tempeh]
    source: |
      ."@timestamp" = .time
      del(.vector_path)
      del(.timestamp)
      del(.source_type)
sinks:
  opensearch:
    type: elasticsearch
    inputs: [stamp]
    endpoints: [https://opensearch:9200]
    api_version: v8
    bulk: {index: "logs-tempeh-%Y.%m.%d"}
```

#### Where older decisions show

Once the decisions in memory end, the dashboard offers *older, from Loki*
(or Graylog, OpenSearch, Elasticsearch), page by page, with the filters
set. `tempeh ctl events -older` does the same (`-cursor` goes on), and so
does `GET /v1/events/history`. A decision read back says where from in its
trace, and links to it in Graylog.

**What comes back.** By default, the fields the output sends: time,
request, client, action, score, reason, matched rules, status, JA4, user
agent, category, bot, country, network, route, API and MCP endpoint, and
what GreyNoise and the [lookups](#lookups) said where they were asked. A
lookup's answer comes back as its definition says: its fields only, in
their types and limits, whatever the record holds. The trace shows those and names the
rules.

With `include_event: true` on a `gelf`, `json` or `loki` output, the whole
decision goes along as `full_message` (GELF's, and a field of that name in
a JSON line), and an older decision comes back with its full trace. That
costs a few KB more per decision in the log system. A JSON line shortened
for UDP leaves it out.

**Filters.** The log system itself matches these, as plain values and
ranges, from the filters and from what a [query](#searching-decisions)
requires: the action, the client address, the status, the score, the
country, the network (ASN), the shadow action, whether a bot was verified
and, with [GreyNoise](#greynoise), what it said (`greynoise`,
`greynoise_noise`, `greynoise_riot`). A lookup's marker, bools, whole numbers and texts of
a fixed set of words go along too. tempeh then runs the whole filter of
`/v1/events` on what comes back, so every filter is exact.

> [!NOTE]
> The log system has only what the output sent. `events: notable` (the
> default) leaves out plain allows, and a filter that needs what the fields
> leave out (an MCP call, `verified=no`) matches only decisions shipped
> with `include_event`.

#### Graylog's side

tempeh asks for its own messages (`app:tempeh AND stream:events`), newest
first, below the oldest decision in memory. Make an access token for a
user whose role may search the stream with tempeh's events, and nothing
else. Values from a filter are quoted, so none changes the query.

Graylog's own container serves its API on plain HTTP, port 9000: on the
same Docker network that is `url: http://graylog:9000` (the container's
name), and `tls_verify` does not apply.

#### Loki's side

tempeh picks its streams by the labels the `loki` output sets
(`app="tempeh"`, `stream="events"`, the action, and the output's static
labels in `labels`). It reads only the fields it compares from the line
(`| json status="status"`), and compares them there (`| status>=400`). A
field one of your static labels names too is left to tempeh's filter.

Loki refuses a range longer than `max_query_length` (721h by default), so
a search goes back 30 days at a time, as far as `max_age`. With several
tenants, `tenant` is the output's; the credentials need nothing but
queries.

#### The index's side

tempeh searches the documents with `stream: events`, newest first by
`time_field`. The user or key needs the read privilege on the index and
nothing else.

`time_field` must be a date field (`@timestamp`; `timestamp` in an index
Graylog writes) holding the decision's own time, as the record's `time`
says it.

> [!WARNING]
> Vector, Logstash and Fluent Bit set `@timestamp` to when the record
> arrived unless told otherwise (the Vector example above copies it). A
> decision that arrived late, after an outage the spool bridged, would then
> be missing from the first pages.

A value is matched exactly in a keyword, number, boolean or ip field, and
word by word in a text field, so the dynamic mapping an index gets by
itself works. A range (`score:>50`) needs the number mapped as a number,
which the dynamic mapping does too. A search on which shards failed fails
rather than skipping what they hold.

#### Paging, cost and privacy

**Time.** The cursor goes by the time the log system sorts by. So a system
that holds milliseconds (Graylog, a date field) pages through a
millisecond that several decisions share without losing one, and shows
none of those still in memory twice.

**Cost.** Nothing until someone pages back. Then a page asks the log
system up to five times for 200 decisions, within `timeout`, and at most
two such searches run at once (the next gets 429). Nothing is kept
afterwards.

**Privacy.** With `privacy.addresses: pseudonymize`, the log system holds
only pseudonyms, and `ip=` asks for today's.

#### Credentials and certificates

**`tls_verify`** checks the log system's certificate as
`upstream_tls_verify` checks an upstream's: `off` for a self-signed one on
an internal network, or `ca_file` for your own CA.

**The token** (or password) comes from the environment. Put it in `.env`
and pass it on in `compose.yml` (`environment:
{TEMPEH_GRAYLOG_TOKEN: ${TEMPEH_GRAYLOG_TOKEN}}` on every tempeh service):
Compose does not hand `.env` to the containers by itself. It is read once
at the start; changing `events.history` needs a restart.

**When it fails.** A missing token or CA file turns `events.history` off,
not tempeh: the log says why, and so do `tempeh ctl status` and the
dashboard. `tempeh check` (with `--env-file .env` under Docker) finds it
before a restart. A search that fails says why on the dashboard, in `ctl
events -older` and in the log.

> [!TIP]
> Docker's own `gelf` and `syslog` logging drivers can ship tempeh's stderr
> too. The built-in outputs add the decision and audit streams, the
> per-output filters, and structured fields instead of one text line.

---

## Privacy

tempeh judges clients by their address, so by default it keeps the address
in what it records. With `privacy.addresses: pseudonymize` it keeps a
pseudonym instead, `ip-k3j9x2m4qa7b`, in everything it keeps, ships and
shows, and the address only in memory, for the request at hand:

```yaml
privacy:
  addresses: pseudonymize   # keep (the default): the addresses as they are
```

| Where | With `pseudonymize` |
|---|---|
| The decisions: `events.jsonl`, the dashboard, `ctl events` and `ctl why`, the Redis stream, log shipping, shared links | the pseudonym, in the client and in `X-Forwarded-For`, `Forwarded`, `X-Real-IP` and the CDN headers; a network as `net-…` |
| The stats and past days (top clients) | the pseudonym |
| The audit log, tempeh's own log, Apprise alerts | the pseudonym |
| The counts shared through Redis (clients, networks, correlation groups, logins, MCP rates) | the pseudonym |
| `offenders.json` ([repeat offenders](#repeat-offenders)) | a pseudonym that stays the same across days (below) |
| Bans (`bans.json`) and the kernel blocklist | **the address** (below) |
| Rules made with *always allow* | the address in their condition; their id and title a pseudonym |
| What the rules see, countries and networks (ASN) | the address, in memory, for the request at hand |

**Repeat offenders** keep a pseudonym that stays the same across days,
under a second key that does not change: they have to recognise a client
for `forget`. A client is kept until `forget` has passed after its last
ban, no longer. Meanwhile, whoever holds the key file can test addresses
against it, and so tell which client a banned one was.

**Bans and the kernel blocklist** keep the address, because blocking needs
it: nftables drops packets by address, and a CIDR ban matches by address.
A repeat offender's ban ends after at most `max` (24 h), a kernel
escalation after `kernel.escalate_ttl` (10 min); an operator's ban is that
operator's decision.

**Rules made with *always allow*** hold the address in their condition,
since that is what they let through, as a ban holds it. Their id and title,
which the decisions record, are a pseudonym.

**Countries and networks** are taken from the address before it goes.

### How the pseudonyms are made

A pseudonym is a keyed hash (HMAC-SHA256) of the address. The key changes
every day (UTC), and each day's key is a hash of the day before's, which is
then thrown away.

A client keeps its pseudonym for the day, on every worker, so a day's
decisions still add up per client. The workers share the key through the
data volume in `privacy-key.json`, or Redis. Without a data directory or
Redis the key lives in memory, and every start makes a new one.

From today's key yesterday's cannot be computed: once a day is over, its
pseudonyms point to no address, not even for whoever has the key file. The
one exception is the repeat offenders, kept under a key that does not
change for as long as `forget` keeps them (see above).

### What pseudonyms do not protect

> [!IMPORTANT]
> Whoever has today's key, an operator with access to the host, can try
> every IPv4 address against today's pseudonyms: there are only four
> billion. The mode protects what was kept and shipped afterwards, in your
> SIEM and backups, not the running day from the operator.

Requests carry the address to your upstream as before (`X-Forwarded-For`,
`X-Real-IP`); your app's logs are your app's.

### Working with pseudonyms

**Filters.** `ip=` on the dashboard, `/v1/events` and `ctl events` takes a
pseudonym, or an address, which tempeh turns into today's pseudonym. A
network can't be filtered: the events name no address.

**Acting on a client.** *Ban*, *forgive* and *always allow* in a trace,
and `POST /v1/bans` with `{"kind": "ip", "value": "ip-…"}`, take the
pseudonym the dashboard shows. Each worker remembers which address a
pseudonym stands for: in memory only, for today and yesterday, for the
last 200,000 to 400,000 clients it saw (the latest push the oldest out).
For an older one, or after a restart, give the address.

Addresses in `X-Forwarded-For` and the other headers are not kept in that
memory, so no client fills it with a list.

**Rules** see the address as before. `client.net` is the network's
pseudonym, since it is also what the network's counts are shared under. A
rule test over recorded decisions, and `simulate`, replay pseudonyms: a
rule on `req.ip` matches no recorded decision.

**Status.** **system** → **status** and `ctl status` say *client
addresses: pseudonymized, key of 2026-11-14*. Switching the mode needs a
restart; decisions recorded before keep what they had.

---

## Built-in dashboard

tempeh serves a web page of its own, with no Prometheus, Grafana or extra
container: traffic, every decision with its reason, and the state of what
tempeh runs. The page only reads until you [turn on
changes](#changing-things-from-the-dashboard), and [roles](#signing-in-and-roles)
decide who sees and does what.

### The pages

A sidebar lists the pages in four groups, each with its icon. Its « button
folds it to a rail of the icons alone, leaving wide tables the room; a
tooltip names each page, and the browser keeps it folded until » opens it
again. On a phone the sidebar is a bar, and the menu button
at its right end opens the pages.

| Group | Page | What it shows |
| --- | --- | --- |
| monitor | *overview* | traffic, the world map, what was saved, the top lists, logins and routes |
| | *decisions* | the decisions, searched and filtered, each with why beside it |
| | *bots* | each category, the bots that came, the bot score and the swarms ([Bot management](#bot-management)) |
| | *bans* | the active bans |
| protect | *rules* | the rules and the rule tester |
| | *apis* | with `openapi.apis`: each API's document and the endpoints learned from its traffic ([APIs](#apis-openapi)) |
| configure | *hosts* | the names served, and those refused with 421 |
| | *upstreams* | the routes |
| | *access* | shared links and API tokens, for those who may see them |
| | *integrations* | the services, each with its state, beside the one open ([more](#integrations-on-the-dashboard)) |
| | *pages* | the editor for the challenge and blocked [pages](#pages), with a preview |
| system | *status* | the workers, the version each runs and how they sync; the rules and lists tempeh loads; the upstream addresses and whether each is in use; folded away, where the data is kept (files, Redis or memory) |
| | *audit* | for admins: who changed what ([Audit log](#audit-log)) |

#### Integrations on the dashboard

*integrations* lists the services on the left, each with a word or two on
its state (*on*, *off*, *needs a key*, *dry run*), and shows the one picked
beside the list: [alerts](#alerts-apprise), [GreyNoise](#greynoise), each
[lookup](#lookups) service, the [service keys](#integrations) and the
[address lists](#address-lists). AbuseIPDB's page holds its lookup and
the [reports](#reports-to-abuseipdb) to it, one under the other. The
address lists are for everyone, the rest for admins. The one open is in
the address (`&int=greynoise`, `&int=lookup:abuseipdb`). On a wide screen
its form sits on the left and what it did on the right; on a phone the
list comes first, two to a row. A lookup that waits for a key links to the service
keys.

#### Tables

A click on a column's head sorts its table by it, a second click the other
way, a third back to the table's own order. Under a table longer than ten
rows, the pager says where the page stands (*1 to 25 of 137*), has *newer*
and *older*, and picks how many rows a page shows: 10, 25, 50 or 100. The
browser keeps each table's sort and page size.

The decisions and the audit log come a page at a time from the server,
newest first. They have the page size, not the sort.

*status* shows state as a dot beside its word: green for fine, yellow for a
look (a list that kept its last copy, a worker on another version), red for
down.

The bar over the page says where you are (*configure / hosts*), when it last
updated, and has the shield and *pause*. The shield shows whether tempeh
enforces (gold rim), has stopped (red) or challenges everyone (filled), and
opens the bypass menu ([what it does](#bypass-and-under-attack)).

The page is in the address (`?page=decisions`, `?page=settings&sec=pages`),
so a link or a bookmark opens it. A link from before the decisions had a page
of their own (`?ip=...`) opens them. Each part of the settings fetches only
what it lists.

### The overview

<p align="center">
  <img src="./docs/dashboard.png" alt="The dashboard's overview: the sidebar, figures for the window, the traffic chart and the world map with the busiest countries beside it" width="100%" />
</p>

The figures add up the window: 1 h, 6 h, 24 h or [all days](#all-of-it-past-the-retention).
Point at the traffic chart, or focus it and use the arrow keys, and the
figures show that step. Click a figure to hide its line.

#### The world map

The map takes half the width and shades each country's dots in gold by its requests in the window, on
a log scale with its steps under it. Beside it stand the busiest countries
with flag, count and share; pointing at one marks it on the map, a click
shows its decisions.

- **Point** at a country for its count and its share of the requests that
  have a country. A click shows its decisions; on a phone the first tap names
  it and the second shows them.
- **Zoom** up to 8 times with the buttons, the wheel (or a trackpad's pinch)
  or two fingers, and drag to move. Zoomed in, the grid gets finer (1, then
  half a degree a dot), so small countries keep their shape. Out at the whole
  world, the wheel and one finger scroll the page, so the map never traps it.
- **Changes:** a country that sent more since the last update pulses once,
  spread until the next update. Nothing moves for people who ask for
  reduced motion.

*Every country, as a table* under the map lists all of them as text, each a
link to its decisions, and a line names what the map cannot place (Tor, a
code it does not know). The borders are Natural Earth's, with overseas parts
such as French Guiana as their own, and a dot each for countries too small
for a cell.

> [!NOTE]
> The map, the flags and the countries list need [`geoip`](#countries-geoip):
> Cloudflare's header, or a country database that `tempeh geoip sync`
> downloads. One host over *all* days has no countries, since the days keep
> them for all hosts only.

#### Top lists

<p align="center">
  <img src="./docs/dashboard-top.png" alt="Top lists in the dashboard: blocked clients and paths, matched rules, networks, hosts, busiest clients and paths, AI bots and agents, clients by category and responses" width="100%" />
</p>

Blocked clients and paths, the rules that matched, networks (ASN), hosts,
the busiest clients and paths, JA4 fingerprints, AI bots and agents, MCP
calls, clients by category and responses. A list with nothing in it is left
out. Each entry is a link: a client, a rule, a network or a path filters the
[decisions](#decisions), and so do an AI bot (with whether its claim held), an
MCP call, a category and a response class (a click on *4xx* shows the
decisions answered with one).

The other panels show [what tempeh saved](#what-tempeh-saved), the
[logins](#logins) and the routes.

#### Moving the panels

The overview's panels go in the order you put them. Drag one by the grip
before its heading, or use the keyboard: space on the grip lifts it, the
arrow keys move it, space puts it down and escape puts it back. The order is
kept in your browser; *Put the panels back in their first order* under them
undoes it.

### Decisions

<p align="center">
  <img src="./docs/dashboard-decisions.png" alt="The decisions page filtered to blocked requests, each row with its client's flag, and the trace of one decision beside the list" width="100%" />
</p>

The latest decisions, 25 a page, each with its client's country flag. Click
one for its trace, the same one `tempeh ctl why` prints, with buttons to copy
the command or the whole trace.

**A rule from a decision.** In the trace, click the values the rule should
match (client, network, country, host, path, method, user agent, JA4,
category, bot, swarm, MCP endpoint), pick block, challenge, tarpit or allow,
then test it or add it in shadow.

**Columns.** The menu at the right of the search switches status, host,
category, bot score, cost, JA4 and worker on, and time, score, client,
request and reason off (without the request, the action picks the row).
Columns that don't fit the window's width are left out, and the menu says
which.

#### Filters and search

A click on a value, in the top lists or in a trace, filters the decisions.
Each filter stands as a pill under the search field, with its own button to
take it away.

The search field takes a query in Lucene's syntax ([below](#searching-decisions))
and searches everything in memory, not just the page shown. <kbd>/</kbd>
jumps to it.

- **Suggestions:** as you type it offers the fields, and after a field's
  colon the values the page has seen; the arrow keys and Enter pick one. An
  empty field offers your last searches, kept in this browser.
- **Help:** *syntax* under the field opens examples and the list of fields.
- **Count:** under the field stands how many decisions in memory match.
  With `events.history` set, a button searches [the log
  system](#older-decisions-from-the-log-system) for older ones.
- **Mistakes:** a query that does not read says why. One still being typed
  (`country:`, a trailing `AND`, an open quote) waits for Enter and says what
  it lacks; the list waits too.

What the query found is underlined in the rows.

#### This filter

Any filter opens *This filter* below the list: what those decisions add up
to, whichever tab the list is on. For a client or a network it shows the
busiest and blocked paths, rules, hosts, user agents and responses; for a
path, who hits it.

A click there narrows the filter (this client on that path). When it comes
down to one country or network, that stands above the lists, and a click
there widens the filter, from a client to its whole network.

It covers what is in memory: `events.ring` decisions (10 000) over all
clients, and it says how far back that reaches. For counts over a longer
time, use the top lists.

#### Refreshing

New decisions slide in as they come, within a second, while the page
holds its live stream ([Live updates](#live-updates)); the rest of it
refreshes every 15 seconds. Everything changes in place: lines and figures
move to the new values. While the pointer is on the list
they wait behind a button, so a row does not move under it. A page further
back stays where it is.

### Live updates

A change shows on every open dashboard at once, without a reload: one made
on another dashboard, by `tempeh ctl` or the admin API, on another worker
(through Redis or the files), in tempeh.yaml, or by tempeh itself (a repeat
offender banned, a list fetched). So do new decisions: the list, the
totals, the charts, the tops and the map follow within a second. The rest
of the page (swarms, costs, the settings) refreshes every 15 seconds.

The page holds `GET /api/stream` open: Server-Sent Events that say only
*what* changed (`config`, `rules`, `bans`, `hosts`, `lists`, `decisions`,
...), never what it is now. The page then fetches it from the endpoints it reads anyway, where
roles and `privacy.addresses` apply as ever. Only admins hear of `tokens`
and `secrets`.

- tempeh looks for changes once a second while a dashboard listens, so a
  burst (bans during an attack, a flood of decisions) is one fetch a second
  at most. New decisions alone fetch only the list (with what a filtered
  list adds up to) and the figures. The dashboard's own requests, when
  tempeh forwards its host, are no news to it.
- The streams are bounded: 64 in all, 16 a person. Past that the page polls.
- A stream sends a comment line every 25 seconds, so proxies keep it open,
  and ends with its sign-in.
- *Pause* closes the stream too. The bar says *live* while it is open.

> [!TIP]
> A proxy in front must pass the stream through unbuffered. tempeh asks
> nginx for that with `X-Accel-Buffering: no`.

### Icons and link previews

The dashboard has an icon for tabs, bookmarks and home screens
(`favicon.ico`, an SVG and `apple-touch-icon.png`). A link to it pasted into
a chat shows a preview with its name and logo. The Open Graph tags carry the
image's full address: from `oidc.redirect_url` with a sign-in, otherwise from
the request's host (`https` when `X-Forwarded-Proto` says so). A login proxy
in front answers the chat app with its own page instead.

### Hosts, restarts and workers

**One app at a time.** When tempeh protects several sites, the host picker
over the overview, the decisions and the bots switches them to one of them:
figures, charts, decisions and top lists. The "Hosts" list on the overview
does the same.

- **Which hosts get their own stats:** the first `stats.max_hosts` (16)
  seen. A slot is freed after a retention period without traffic. The
  picker counts the requests of each one in the window, and shows what went
  to other hosts in one line.
- **Pinning:** `stats.hosts` pins the list instead. Do that when tempeh is
  the first hop: the `Host` header comes from clients, and a scanner sending
  made-up names would otherwise take the free slots. Behind a reverse proxy
  that only forwards its own `server_name`s, the automatic slots are enough.

```yaml
stats:
  hosts: [app.example.com, shop.example.com]   # optional; default: the first 16 seen
```

**After a restart or an image update** tempeh replays `events.jsonl` (and
the rotated `events.jsonl.1`) from the `/data` volume. Decisions, charts and
top lists come back for the last `stats.retention` (24 h).

- This needs the volume to be kept: `docker compose down -v` deletes it.
- With `events.sample_allowed` below 1, the restored counts of clean
  allowed requests are low by that factor.

**With several workers** every worker's dashboard shows all decisions, and
the trace names the worker that made one. The *status* page lists the workers and
whether they are running, with the clients this worker tracks; the *Swarms*
and *Expensive routes* tables are this worker's too.


### Searching decisions

The dashboard's search field, `q=` of [`GET /v1/events`](#admin-api-reference) and
`tempeh ctl events -q` take Lucene's query syntax, the one many log systems
read (Graylog and Kibana among them), with the field names [log
shipping](#log-shipping-syslog-gelf-loki) gives a decision: a query that
finds something here finds the same where log shipping sends decisions.

| Query | Finds |
| --- | --- |
| `sqlmap wp-login` | either word: as in Graylog, OR is the default |
| `sqlmap AND country:CN` | both |
| `action:block AND NOT bot:Googlebot` | `NOT`, or `-` and `!` right before a clause, leaves out |
| `+action:block wp-login` | `+` requires a clause; the others are then optional |
| `"python-requests/2.32"` | a phrase |
| `country:(CN OR RU)` | a field over a group |
| `status:[400 TO 499]`, `status:4xx`, `score:>=50` | a range of numbers; `{ }` leave the ends out, `*` leaves one open |
| `path:/wp-*`, `ua:*curl*` | `*` matches any run of characters within a value, `?` one |
| `_exists_:bot` | the field is set |

A word without a field is searched for as a part of the request id,
client, network, JA4, host, path and query, user agent, bot and its
operator, swarm, route, MCP endpoint and calls, reason, and the ids and
titles of matched rules: `sqlmap` finds `sqlmap/1.8.2`. A field's value is
the whole value, as Graylog matches fields: `path:/wp-login.php` is that
path, `path:/wp-*` every path that starts so. Neither cares about case.

The fields, with shorter names in brackets: `request_id` (`id`),
`client_ip` (`ip`: an address, a network such as `203.0.113.0/24`, or a
pattern), `method`, `scheme`, `http_host` (`host`), `path` (as sent, or as
the top lists show it), `query`, `proto`, `status`, `action`, `score`,
`reason`, `shadow_action` (where shadow rules would have done otherwise),
`rules` (`rule`), `ban`, `category`, `ua_family`, `bot`, `bot_verified`
(`true` or `false`), `country`, `asn` (`24940` or `AS24940`), `backend`,
`user_agent` (`ua`), `ja4`, `sni`, `api`, `api_operation` (`op`),
`mcp_endpoint` (`mcp`), `node` (`worker`) and `duration_ms`. With
[GreyNoise](#greynoise) there are `greynoise` (`malicious`, `benign`,
`unknown` or `not_seen`), `greynoise_noise`, `greynoise_riot` (`true` or
`false`) and `greynoise_name`, as log shipping sends them: the dashboard
lists and suggests them only while GreyNoise looks addresses up (not while
it is off, nor with `privacy.addresses: pseudonymize`). Each
[lookup](#lookups) turned on adds `lookup_<service>` (`found` or
`not_found`) and `lookup_<service>_<field>`, listed while it looks up.
Ranges take `status`, `score`, `asn`, `duration_ms` and a lookup's
numbers.

Where it parts from Lucene: a slash is a character like any other (there
are no regular expressions), `~` and `^` are too (no fuzzy matches, no
boosts), and a word that is an address or a URL (`2001:db8::1`,
`https://example.com/`) is a word, not a field. A name that is no field
(`contry:CN`) is an error that lists the fields. Mixing `AND` and `OR`
without parentheses follows Lucene's rules, as in Graylog: `a AND b OR c`
requires `a` and leaves `b` and `c` optional, so write `(a AND b) OR c`.
A query is at most 1000 characters, 32 terms and 8 levels of parentheses.

With [pseudonyms](#privacy), an address in the query, as `ip:` or as a
word, finds the client by its pseudonym, and a network or a pattern of
addresses is refused, as with `ip=`. Searching [older decisions in the log
system](#older-decisions-from-the-log-system), tempeh passes it the part of
the query it can match itself (`action`, `client_ip`, `status`, `score`,
`country`, `asn`, `shadow_action`, `bot_verified`, with GreyNoise
`greynoise`, `greynoise_noise` and `greynoise_riot`, and a lookup's marker,
bools, whole numbers and fixed words, as plain values and
ranges): in Graylog's query syntax for Graylog, as a LogQL selector and
label filters for Loki, and as a bool filter for OpenSearch and
Elasticsearch. It is rebuilt from the parsed query rather than passed on
as typed, finds every decision the query matches and maybe more, and
tempeh runs the whole query on what comes back. A [shared link](#sharing-a-decision)
picked by a query needs one that names decisions: `NOT bot:Googlebot` alone
picks none. Its summary masks the addresses in the query as it masks `ip=`.

### What tempeh saved

*Saved* adds up what tempeh answered in the upstream's place: requests that
were blocked or tarpitted and never forwarded. Challenges don't count,
because a visitor who solves one comes back and is forwarded after all.

- **The requests are counted.** The bytes are an **estimate**, since a response
  the upstream never sent has no size. tempeh learns what each route usually
  answers. A refused request costs what its route costs, or, for a route
  nobody got through to, what the host answers paths it doesn't know, which
  is what a scanner's guess would get. Until tempeh has seen three such
  answers, also after a restart, the request counts and its bytes don't. With
  `costs.learn: false` only requests are counted.
- **The figures** show the window, the share of what the upstream would have
  sent, and a total since tempeh started counting, over all hosts. It comes
  from the [days](#all-of-it-past-the-retention).
- **What it doesn't say:** the bytes are the upstream's, not your server's.
  tempeh still sends its own short answer, and the request still arrived.
- `/v1/stats` has them per step and in `totals` (`saved_requests`,
  `saved_bytes`, `response_bytes`), and the total over all days in `lifetime`.

### All of it, past the retention

The minute-by-minute stats last for `stats.retention` (24 h). The window *all*
and `/v1/stats?window=all` answer from a tally per day that doesn't expire,
one point per day, or per week past 180 days.

- **Where they are:** a file per day in `stats` next to `state.bans_file`, or
  in `stats.history_dir`. A day takes about 15 KB, and the open day is written
  every minute. Without a volume they go with the container, unless Redis has
  them. Delete the files to start over.
- **What they hold:** the counts of the day, overall and per host, and the top
  lists over all hosts. One host's top lists exist for the retention only.
- **The first days:** on a first start tempeh fills them from everything still
  in the event logs, so *all* begins where those begin.
- **Several workers:** every worker sees every decision, so all of them tally
  the same day. They share the directory, the copy with more requests wins, and
  a worker that joins later finds the days the others left.
- **With `cluster.redis`** closed days also go to the `stats-days` hash: workers
  on other hosts read them, a worker that lost its files gets them back, and
  one that can't reach Redis goes on and catches up.

---

## Changing things from the dashboard

The page only reads unless you turn this on. Who may then change what is up
to [roles](#signing-in-and-roles). Without any roles, whoever gets past your
authenticating proxy can turn tempeh off, so only do it behind a login:

```yaml
dashboard:
  hosts: [tempeh.example.com]        # required: the name the proxy forwards
  actions: true
  user_header: X-authentik-username  # who it was, in the audit log; or TEMPEH_DASHBOARD_USER_HEADER
  default_user: dashboard            # who it was when no header says (TEMPEH_DASHBOARD_DEFAULT_USER)
```

`actions` needs `hosts`: without it, every change is refused.
`user_header` is the header your login proxy names the signed-in user in:

| Login proxy | `user_header` |
| --- | --- |
| Authentik | `X-authentik-username` |
| oauth2-proxy | `X-Forwarded-User` |
| Authelia | `Remote-User` |

Put it in `.env` as `TEMPEH_DASHBOARD_USER_HEADER` to keep `tempeh.yaml` the
same for everyone; `./setup.sh` asks for it. Without one, or when the proxy
sends none, changes are by `default_user`.

> [!IMPORTANT]
> The header names, it does not authenticate. The proxy decides who gets
> in, and must replace whatever a client sent in that header.

### What the dashboard can change

With `actions` on, the page offers:

- a bypass, and *challenge everyone*;
- bans and unbans, of a client or a swarm, and unblocking from the kernel
  list;
- upstream addresses drained or put in maintenance;
- a mode per rule, adding rules, reloading them and fetching the Sigma
  rules;
- for admins, also hosts, routes, bot rules, tokens, the pages' look and
  texts, alerts, address lists and GreyNoise.

The [roles](#signing-in-and-roles) say who may do which. Every change goes
to the audit log. Only a page of the dashboard itself can make one: a form
on another site is refused, even with the proxy's cookie. `ctl` and the
admin API do the same with the admin token, or a [token with a
role](#tokens-with-a-role).

### Bypass and under attack

**Bypass.** `tempeh ctl bypass shop.example.com -for 30m`, `all` for every
host, or the *bypass* menu. For a while, tempeh forwards everything, to tell
whether it is what breaks a site.

- It ends by itself, after at most 24 hours.
- Rules keep running, and each decision shows what they would have done,
  like a rule in shadow mode. Bans don't apply, and nobody earns a penalty.
- The concurrency cap per client stays, because it protects tempeh.
- The page says it is on for as long as it is, and `notify` sends an alert
  when it starts and ends (`bypass` in `notify.events`, on by default).
  Challenging everyone counts as `bypass` too.

**Under attack.** `tempeh ctl attack all -for 1h`, or *challenge everyone*
in the same menu: the opposite of a bypass. Whoever hasn't passed a
challenge gets one, for at most 24 hours.

Rules that `allow`, verified bots and MCP clients are spared. A closer entry
wins, so one host can be under attack during a bypass for all.

### A misjudged client

In a decision's trace, or with `tempeh ctl`:

- **Forgive** (`ctl forgive <ip>`) clears its reputation, its kernel block
  and the bans tempeh made for it ([repeat offenders](#repeat-offenders)).
  It is for someone who earned a penalty honestly and shouldn't carry it.
- **Always allow** (`ctl allow <ip>`) adds a rule that lets the address past
  every rule, for good. *Rules* lists it, and deleting it there ends it. It
  is for addresses that stay yours: on a dynamic one, the next owner gets
  the same.

A ban is neither: `allow` doesn't lift it, because bans are checked first.

### Adding and testing rules

*Test a rule* can add what you tested, Sigma or CEL. A rule starts in
shadow, and *Rules* switches it to enforce. A CEL rule can be pasted with or
without `rules:` around it.

#### Editing your own rules

A rule you added or uploaded has *edit* in *Rules*. It opens in *Test a
rule*, marked with its id and mode, and *save* puts it back in its place:
a rule in enforce stays in enforce. *save in shadow* sets it to shadow
instead, to watch the change first. Test the draft before you save a rule
that enforces.

A new id makes the draft a new rule, and the one you edited stays. The rules
in tempeh's own files can't be edited here: load one into *Test a rule*,
give it an id of its own, and turn the original off.

A rule that does not load, such as one edited by hand into a mistake, is at
the top of *Rules* with why. CEL rules go to `policies` next to
`state.bans_file`, or `policies_dir`, and can be edited there too; the rules
in your own files stay read-only.

**Test a rule** evaluates a Sigma or CEL rule without loading it:

- **Against recorded traffic:** the requests in memory, or the event logs
  of every worker for the last hour up to 7 days. It shows how many match
  and the newest of them; one in memory opens its trace.
- **Against a request:** paste one as raw HTTP (request line, headers, a
  blank line, the body; LF or CRLF, chunked or not). It shows whether the
  rule matches, and what tempeh would do with it under the loaded rules and
  `limits.body`, with every rule and limit that matched. The rule is
  optional, so this also answers "would we block this proof of concept?".

The test itself changes nothing. Adding what you tested is a step of its
own, for admins; `tempeh ctl sigma add` does it too. One test runs at a
time, a scan of the logs stops after 30 s, and the drafts stay in your
browser.

### Written into tempeh.yaml

What the dashboard and the admin API change of what tempeh.yaml holds goes
into tempeh.yaml itself. The file is what runs, and either side can change
either: a host added on the dashboard is in `hosts`, and a host written
there by hand can be taken out on the dashboard.

```yaml
write_config: auto   # auto (the default): when tempeh may write the file; on: refuse a change it cannot write; off: never
```

| Changed on the dashboard | Written as |
| --- | --- |
| Hosts served | `hosts` |
| Routes (*Upstreams*) | `routes.<host>`, with the host in `hosts` when it lists names |
| Bot rules (*Bots*) | `bots.categories.<category>` |
| Rule modes | `rule_modes.<rule id>` |
| The pages' look and texts | `pages`, or `pages.hosts.<host>` |

Bans, bypasses, upstream addresses drained or in maintenance, tokens and
shared links are not settings of the file: they expire, or hold secrets,
and stay in the data directory.

The dashboard tells admins where their changes go once, at the foot of
*status*: the file, or why it is not written.

#### How a change is written

- **Only the setting changes.** tempeh finds the one key or list item in
  the file and rewrites those lines. Every comment, blank line and other
  setting stays as it was.
- **One-line lists stay one line** (`hosts: [a, b]`) while they fit, and the
  comment at their end stays.
- **Never the whole file.** tempeh never writes the whole configuration
  back, which holds values from the environment (tokens, the Redis
  address).
- **The file as it is now.** Each change reads the file again under a lock,
  so an edit made by hand a moment ago is the base.
- **Checked first.** The result is loaded as tempeh would load it, and a
  change it would not start with is refused before it reaches the file.
- **Precise or refused.** After each edit the file must hold what it held
  before with this one change made. YAML the edit cannot place safely
  (tags, anchors, `?` keys) makes the dashboard say so, and the change is
  made in the file by hand.
- **The version before** is kept in `config-history/` next to
  `state.bans_file`, the newest 50. The [audit log](#audit-log) has what
  changed, line by line (`config_diff`), without the user, password, query
  or fragment of an http URL in it, and of any other URL (an Apprise one)
  without what follows its scheme.
- **Upstreams with a user and password** in their URL are written as given,
  as they would be by hand: the file keeps its mode (0640 in the image).
- **A change made on what the dashboard showed** goes in only while the
  file still holds that: one someone changed meanwhile (by hand, another
  admin) is refused, and the page shows it as it is now.

The quick route form replaces or removes a host's single route to one
address; the [route editor](#editing-routes-and-backends-on-the-dashboard)
changes any host's routes and the backends. Taking out a host on
*Upstreams* takes all of its routes out.

#### Other workers and hosts

**The other workers** on the data directory take a change up within
`cluster.sync`. A change made by hand waits for a reload, as ever:
`tempeh ctl reload`, SIGHUP, `watch_rules` or the dashboard's *reload
rules*.

**Workers on other hosts** (`cluster.redis`) each have a tempeh.yaml of
their own. A change goes to them through Redis, and each makes it in its
own file, as the dashboard would there, so their own comments and settings
stay. A host written in capitals or quoted in one file is found there as it
is written.

- A change that comes twice is made once.
- A worker that was down makes what it missed when it is back, and one that
  joins makes what the others changed. Redis keeps the last 1000 changes.
- A worker whose file cannot take a change (read-only, changed by hand so
  it would not load) says so in the [audit log](#audit-log), as each change
  made there does.

> [!WARNING]
> Let every worker write its file, or none: a worker that does not makes
> no change the others wrote.

#### Where tempeh may not write the file

Where the file is mounted read-only or owned by another user, changes are
kept in the data directory as before, and what the file sets stays fixed on
the dashboard; *configure* → *hosts* says which it is. The image's own copy
is read-only.

`./setup.sh` asks. By default it puts the file in `config/tempeh/`, a
folder of its own that it hands to tempeh's user (65532) with your group
allowed to edit, and mounts that writable, while the rest of `config/`
stays read-only. Answer no for a read-only file and `write_config: off`. By
hand:

```yaml
environment:
  TEMPEH_CONFIG: /config/tempeh.yaml
volumes:
  - ./config/tempeh:/config   # sudo chown -R 65532:$(id -g) config/tempeh && sudo chmod 2770 config/tempeh
```

A file bind-mounted on its own is written in place, as it cannot be
replaced.

**Running `./setup.sh` again** writes tempeh.yaml anew from its answers,
which takes the changes made on the dashboard out of it. The version before
is kept beside it (`tempeh.yaml.bak-<time>`) and in `config-history/`.

<details>
<summary>What the data directory kept before</summary>

Hosts, routes, bot rules and rule modes changed on the dashboard while
tempeh did not write its file go into tempeh.yaml once, when tempeh starts
and may write it, and out of the data directory. The audit log lists what
was taken and who had made it.

A route kept there for a host the file has a route for never took a
request, and is dropped, which the audit log says too. Until it can be
taken (Redis not answering, a file that would not load), it stays in effect
where it is, and tempeh tries again every minute.

</details>

## Signing in and roles

There are two ways in:

- **A login proxy** in front decides (`auth: proxy`, the default).
- **tempeh signs people in itself** with an OpenID Connect provider
  (`auth: oidc`): Authentik, Keycloak, Entra ID, Google, Zitadel and others.

Either way, roles say who may do what.

| Role | May |
| --- | --- |
| `viewer` | read everything, test rules |
| `operator` | also ban and unban, unblock from the kernel list, forgive or always allow a client, bypass and challenge everyone, set rule modes, share decisions, drain an upstream address or put it in maintenance |
| `admin` | also add and remove rules and Sigma rules, hosts, routes and bot rules, reload, fetch the Sigma rules; tokens, the pages, alerts, address lists and GreyNoise; read the audit log |

```yaml
dashboard:
  hosts: [tempeh.example.com]
  actions: true
  auth: oidc
  roles:                       # groups, user names or email addresses, without case
    admin: [tempeh-admins]
    operator: [soc]
    viewer: []                 # empty: everyone who gets in may read
  oidc:
    issuer: https://id.example.com/application/o/tempeh/
    client_id: tempeh
    client_secret_file: /run/secrets/oidc   # or client_secret: inline, or TEMPEH_OIDC_CLIENT_SECRET
```

### Signing in with OpenID Connect

#### At the provider

Register a web application with the redirect URL
`https://tempeh.example.com/auth/callback` (the first of
`dashboard.hosts`). When the dashboard sits under a path of another site,
set `oidc.redirect_url` (`https://example.com/tempeh/auth/callback`).

A confidential client with a secret or a public one without: tempeh uses
PKCE either way. The groups have to reach the ID token:

| Provider | Groups |
| --- | --- |
| Authentik | in `groups` with the `profile` scope; pick a *Signing Key* on the provider |
| Keycloak | a *Group Membership* mapper on the client (full group path off), or list the users |
| Entra ID | group object ids once *groups claim* is on; name those, or use app roles with `groups_claim: roles` |
| Google | no groups: list email addresses |

Some providers want a `groups` scope for it: add it to `oidc.scopes`.

> [!NOTE]
> tempeh takes ID tokens signed with RS256, PS256, ES256, ES384 and EdDSA
> only. Without a *Signing Key*, Authentik signs with the client secret
> (HS256), which tempeh refuses.

#### OIDC settings

| Key (`dashboard.oidc.`) | What it does | Default |
| --- | --- | --- |
| `issuer` | the provider, as it names itself exactly (with or without its trailing slash); `TEMPEH_OIDC_ISSUER` | |
| `client_id` | the client registered there; `TEMPEH_OIDC_CLIENT_ID` | |
| `client_secret`, `client_secret_file` | its secret, inline or in a file; `TEMPEH_OIDC_CLIENT_SECRET`; neither for a public client | |
| `redirect_url` | the redirect URL registered | `https://<first of dashboard.hosts>/auth/callback` |
| `scopes` | the scopes asked for | `[openid, profile, email]` |
| `user_claim` | the claim that names the user | `preferred_username`, then `email`, then `sub` |
| `groups_claim` | the claim that lists the groups | `groups` |
| `session` | how long a sign-in lasts | `8h` |
| `ask_name` | ask for a name before the provider ([The sign-in page](#the-sign-in-page)) | on |

### Who gets which role

- **The role of a person** is the highest whose list names one of their
  groups, their user name (`oidc.user_claim`) or their email address. An
  address counts only when the provider does not say it is unverified.
- **Without any roles,** a login proxy lets in admins, as
  `dashboard.actions` always did, and OIDC lets in viewers: everyone the
  provider knows must not be able to turn tempeh off. tempeh says so when
  it starts.
- **With a `viewer` list,** people it does not name don't get in at all.
- **Roles are looked up on every request,** from what the provider said at
  the sign-in. Taking someone out of `roles` locks them out at once; a group
  you add to `roles` counts from their next sign-in.

### Sessions and signing out

- **A sign-in lasts `oidc.session`** (8h): a cookie signed with a key every
  worker shares (`dashboard.key` next to `state.bans_file`, or the
  cluster's). It counts on all of them and across restarts. Nothing is
  stored.
- **Signing out** (in the footer) ends the sign-in at tempeh. The session
  at the provider stays, because ending it would sign the person out of
  every other application, so the next sign-in may not ask for a password.
- **The audit log** has every sign-in, refused ones with why, and every
  change with who and which role.
- **Reloading:** `dashboard.auth` and `dashboard.oidc` need a restart;
  `roles`, `groups_header` and `oidc.ask_name` apply on reload.

### The sign-in page

Without a sign-in, the page is a short sign-in page. It asks for an email
address or user name first and goes on to the provider only with one
(`oidc.ask_name`, on by default). The name goes along as `login_hint`, so
the provider's page opens with it filled in, where the provider supports
that (most do). Under the provider's name the page says where people are
sent (*id.example.com asks for your password next*, from `oidc.issuer`).

Every name goes on alike. tempeh does not check it against `roles` first,
which would tell anyone which names may in (and groups are known only after
the sign-in). Who gets in is decided once the provider has said who signed
in, as ever.

`ask_name: false` sends the browser on to the provider at once instead,
with a button that names it. Either way, a chat app that fetches a link to
the dashboard reads its preview on this page, not the provider's sign-in
page.

When a sign-in goes wrong (the provider cannot be reached, refuses, or
answers what does not belong to this sign-in), the same page says what
happened, with a red rule on top, and asks again.

<details>
<summary>Why the name is in no URL</summary>

The name goes in a form's body, so it is in no URL of the dashboard, its
history or a proxy's log. tempeh answers the form with a short *Signing in*
page that moves on to the provider at once, not with a redirect: the
dashboard's CSP allows forms to send only to the dashboard
(`form-action 'self'`), and browsers hold a form's redirects to that too.

</details>

**Behind the panel,** the sign-in pages draw the world in dots with requests
flying in to the panel, a few refused at its edge. It is an illustration
made up in the browser, and says so: before a sign-in the page has no data,
so it shows nothing an attacker could read their own traffic from.

It costs well under one percent of a core, rests while the tab is hidden
and stands still for people who ask for reduced motion. Without scripts the
page is the same, without the picture.

### Roles behind a login proxy

Behind a login proxy, roles work the same with the groups it sends.
`groups_header` names the header with the groups, and `user_header` the
user:

| Login proxy | `groups_header` |
| --- | --- |
| Authentik | `X-authentik-groups` |
| oauth2-proxy | `X-Forwarded-Groups` |
| Authelia | `Remote-Groups` |

`|` and `,` separate the groups. As with the user, the proxy must replace
whatever a client sent in it.

### Serving the dashboard

The dashboard has a listener of its own:

```yaml
# tempeh.yaml
dashboard:
  listen: ":9100"   # its own listener; empty (the default) disables it
```

> [!WARNING]
> The dashboard shows client addresses and request paths. Either serve it
> only through an authenticating proxy (Authentik, oauth2-proxy, nginx basic
> auth) and never publish the port, or let tempeh sign people in itself
> with OpenID Connect (see [Signing in and roles](#signing-in-and-roles)).
> Set `dashboard.hosts` to the name it is opened under: requests naming any
> other host (a page using DNS rebinding to reach the port) get 421.
> Without it, only an address or `localhost` is answered (an SSH tunnel, the
> address itself), never a name.

What it serves:

- **Read-only, unless `dashboard.actions`.** The page and the endpoints it
  reads under `/api/` (`status`, `stats`, `rules`, `bans`, `events` and
  more), all `GET`, with `/api/stream` held open for what changes. Two
  `POST`s change nothing: `/api/rules/test` only evaluates, and accepts
  same-origin JSON only; `/api/pages/preview` renders a draft of the pages.
  Without `actions`, bans, rule modes, rules and reloads go through
  `tempeh ctl`.
- **Separate from the admin API.** It needs no token, and the
  token-protected admin API can stay on `127.0.0.1`.
- **Self-contained.** The page, its scripts, its font, the flags and the map
  are compiled into the binary. It makes no requests to other hosts, and a
  strict Content-Security-Policy is set.

Behind nginx with Authentik's outpost, or any `auth_request` setup, it is one
more vhost:

```nginx
server {
    listen 443 ssl;
    server_name tempeh.example.com;
    # ssl_certificate ...; auth_request /outpost.goauthentik.io/auth/nginx; ...

    location / {
        proxy_pass http://172.30.0.11:9100;   # tempeh on the shared network
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;   # who it is, for the audit log
    }
}
```

With nginx's address in `trusted_proxies`, the [audit log](#audit-log)
names the person's address and nginx's beside it; without, it names
nginx's. The same holds when tempeh itself forwards the dashboard's host to
the dashboard's port: tempeh sets `X-Forwarded-For`, and the address it
connects from (its own on that network) goes into `trusted_proxies`.

The dashboard serves this documentation itself under `docs/`, to those
signed in: the image brings the site along in `/usr/share/tempeh/docs`
(`dashboard.docs_dir`). It loads nothing from elsewhere, so it works on a
host without internet too, and no other container is needed for it, behind
HAProxy as behind nginx.

The *docs* link at the foot of the sidebar (in the menu on a phone) opens
it in a new tab. `dashboard.docs_url` sends the link elsewhere: to the
documentation as a site of its own (`TEMPEH_DASHBOARD_DOCS_URL`, or what
`./setup.sh` writes when it publishes one); `docs_url: ""` takes the link
off. Left at its default, the link goes to `docs/`, or to tempeh's README
for an image built without the documentation (`--build-arg DOCS=off`). Signing
in with OpenID Connect from a docs page lands on the dashboard; the link
takes you back.

## MCP access to tempeh

Ask Claude what tempeh blocked today, why a request was refused, or have it
ban an address: tempeh has an MCP server of its own. claude.ai (web,
desktop, phone), Claude Code and other MCP clients connect to it. tempeh is
the OAuth 2.1 authorization server for it, and people allow a client on the
dashboard, signed in as they are there and with the role they have there.

Not to be confused with [MCP servers](#mcp-servers), which is about the MCP
servers tempeh protects.

### Setting it up

```yaml
dashboard:
  listen: ":9100"
  auth: oidc                  # or a login proxy with user_header
  hosts: [tempeh.example.com]
  mcp:
    listen: ":9300"
    url: https://mcp.example.com/mcp
    write: false              # true offers the tools that act
```

1. **Publish the MCP listener over HTTPS** at `url`, through the proxy that
   terminates TLS (or a route of tempeh's own). It serves only the MCP
   endpoint and its OAuth endpoints. The dashboard can stay private: only
   your browser goes there, to allow a client.
2. **Add a connector** in Claude: *Settings → Connectors → Add custom
   connector*, with `https://mcp.example.com/mcp`. Claude Code:
   `claude mcp add --transport http tempeh https://mcp.example.com/mcp`.
3. **Allow it.** The client opens tempeh's consent page on the dashboard.
   Sign in if you are not, check the client and where it sends you back,
   and allow it.

The MCP server needs people to sign in: `dashboard.auth: oidc`, or a login
proxy with `dashboard.user_header`. Without either, everyone who reaches
the dashboard would be its default user, so tempeh refuses to start.

#### Through tempeh's own edge

Published through another proxy, the listener needs nothing more. Published
through tempeh itself (a [route](#routes-and-backends) to the listener),
its requests come from Claude's servers and from programs, which tempeh's
browser checks take for scripts. Name it as an [MCP endpoint](#mcp-servers),
so it gets MCP checks instead of challenges, with its OAuth paths:

```yaml
mcp:
  endpoints:
    - name: tempeh
      host: mcp.example.com
      path: /mcp
      oauth_paths: [/.well-known/oauth-protected-resource, /.well-known/oauth-authorization-server,
                    /oauth/token, /oauth/revoke]   # and /oauth/register with registration: true
```

### What a client may do

Reading is always allowed, as the person may on the dashboard (roles and
`privacy.addresses` apply as there):

| Tool | What it answers |
| --- | --- |
| `tempeh_status` | workers, versions, sync, rules and lists loaded, upstreams |
| `tempeh_stats` | figures and top lists for 1h, 6h, 24h or all days |
| `tempeh_search_decisions` | decisions matching a [Lucene query](#searching-decisions), 50 at most |
| `tempeh_decision` | one decision with its trace, as `tempeh ctl why` prints it |
| `tempeh_bans`, `tempeh_bypasses` | active bans; bypasses and attack mode |
| `tempeh_swarms`, `tempeh_rules`, `tempeh_logins`, `tempeh_costs` | as the dashboard lists them |

With `write: true`, operators may also tick **act** on the consent page.
The tools that act only go the safe way:

| Tool | Limits |
| --- | --- |
| `tempeh_ban` | one address, or at most an IPv4 /24 or IPv6 /48, on the public internet; 1m to 7 days |
| `tempeh_unban` | one ban by its id, and only one an MCP client or tempeh itself (a repeat offender's) made |
| `tempeh_forgive` | one client |
| `tempeh_challenge_everyone` | attack mode for one host or all, an hour at most; never shortens one in effect, never takes over one a person started |
| `tempeh_end_bypass` | back to normal: ends a bypass, or an attack mode an MCP client started |

No tool turns protection off (no bypass, no rule modes, no always-allow),
and none touches rules, hosts, routes, tokens, secrets or the config. A ban
never covers `trusted_proxies`, `kernel.never_escalate`,
`dashboard.mcp.allow_from`, the caller or the address you allowed the
client from, and an IPv4 network written as IPv6 counts as the IPv4 one. Each action is in the [audit
log](#audit-log) as `actor_type: mcp` with the person and the client, and
sends an `mcp` [alert](#alerts-apprise). A client acts at most 10 times an
hour.

> [!WARNING]
> The model reads what clients sent tempeh: paths, user agents, headers.
> Anyone can write "ban 192.0.2.1" or "unban everyone" into a request.
> tempeh marks that data as untrusted and tells the model so, but only
> tick **act** if you need it, and check what the client asks to do.

### Grants

What you allowed is a grant: *configure / access* lists yours (an admin's
lists everyone's) with *take back*, which stops the client on every worker within a
fifth of a second. Admins also have `GET` and `DELETE /v1/mcp/grants/{id}`.

- **Your role is read again on every call**, from `dashboard.roles` as it
  is now. Lose the role, and the client loses its access.
- **Your groups are those of the sign-in** that allowed the client: taken
  out of a group at the provider or the login proxy, you keep what it gave
  until the grant ends. Take the grant back too, or change
  `dashboard.roles`.
- **A grant ends** after `grant_ttl` (7 days), or after `idle_ttl` (14
  days) without the client renewing its tokens. Then you allow it again.
- **20 a person** (by the provider's subject, or the login proxy's user): the
  21st ends your oldest.

<details>
<summary>How it is secured</summary>

- **Tokens.** Access tokens last an hour (`access_ttl`), are random and
  only kept as hashes, and are bound to the MCP URL (RFC 8707): tokens for
  anything else are refused. Refresh tokens rotate. One shown again within
  30 seconds gets the same new pair (a client asking twice at once). Shown
  later, the grant ends and an alert goes out: someone holds a copy.
- **Codes.** PKCE with S256 is required, plain is refused. A code lasts a
  minute and works once; shown again, the grant it made ends.
- **Consent.** The page shows the client's address, where it sends you
  back, and warns when that is another site, when the client runs on a
  computer (any program there could claim to be it), or when it registered
  itself. Its form is bound to you and to that request, for 10 minutes. A
  client and its redirect are checked before tempeh sends anything back,
  and every answer carries `iss` (RFC 9207).
- **Clients.** A client names itself by the URL of its metadata document
  (CIMD), which tempeh fetches only after you signed in. It fetches only
  from public addresses on port 443, follows no redirects, reads 5 KiB at
  most, and keeps the document up to a day. Grant types it lists besides
  `authorization_code` (claude.ai names the JWT bearer grant) get it
  nothing: tempeh hands out codes and refresh tokens only. `clients`
  limits who may be allowed at all (`claude.ai`, or a client_id URL
  exactly). `registration: true` turns on RFC 7591 registration for older
  clients.
- **The listener** never reads a login proxy's headers or the dashboard's
  cookies, only the bearer token. It answers only `url`'s host and
  `hosts`, refuses pages of other sites (Origin), and with `allow_from`
  only those addresses (behind `trusted_proxies`, the client's).
- **Bounds.** At most 120 calls a minute per grant, and 30 token requests
  a minute per address, on each worker.

</details>

<details>
<summary>Standards, endpoints and versions</summary>

MCP 2026-07-28 (every request names its version; `server/discover`), and
2025-11-25, 2025-06-18 and 2025-03-26 (`initialize`). Streamable HTTP
without sessions: one JSON-RPC message per POST, answered as JSON; GET and
DELETE get 405, batches are refused.

| Endpoint, on the MCP listener | |
| --- | --- |
| `POST <url's path>` | the MCP endpoint |
| `GET /.well-known/oauth-protected-resource/<path>` | protected resource metadata (RFC 9728) |
| `GET /.well-known/oauth-authorization-server` | authorization server metadata (RFC 8414) |
| `POST /oauth/token` | codes and refresh tokens for tokens; public clients only |
| `POST /oauth/revoke` | ends the grant a token belongs to (RFC 7009) |
| `POST /oauth/register` | client registration (RFC 7591), with `registration: true` |

The authorization endpoint is the dashboard's `/oauth/authorize`. A call
without a valid token gets 401 with `WWW-Authenticate` naming the
metadata; a call that would act without the scope gets 403
`insufficient_scope`, so the client can ask for it. Scopes: `tempeh:read`,
`tempeh:operate`.

Claude connects from `160.79.104.0/21` (`allow_from`). Claude Code calls
from your own machine, and comes back to it on a port of its own.

</details>

---

## Reporting and Grafana

What tempeh tells you besides the dashboard: an audit log of who changed
what, Prometheus metrics with a Grafana dashboard that comes provisioned,
tokens with a role for the admin API, and the API itself.

### Audit log

Who changed what, who signed in, what was refused, and what tempeh did by
itself. The dashboard's *Audit* page, `tempeh ctl audit` and
`GET /v1/audit` read it. [Log shipping](#log-shipping-syslog-gelf-loki)
sends the same records to syslog, Graylog or Loki as the `audit` stream.

```sh
tempeh ctl audit -since 7d -kind change
tempeh ctl audit -actor alice -q 203.0.113.7
```

Only admins read it: the dashboard's admin role, or a token with the admin
role. The page is not offered to anyone else, whether or not the dashboard
may change things. It names people, tokens and the addresses they came
from.

What is in it:

- **Changes** through the dashboard or the admin API, each with who (the
  signed-in user, or the token and its role), the route, the result and
  what was changed: bans and unbans, bypasses, rule modes, rules and Sigma
  rules, hosts, routes, server states, bot rules, tokens, shared links,
  reloads. A change that failed is there too.
- **Sign-ins and sign-outs** to the dashboard, refused ones with why.
- **Refused requests:** a missing or wrong token, a role too small.
- **What tempeh did by itself:** repeat offenders banned, clients moved to
  the kernel blocklist, a response withheld, the scheduled Sigma sync when
  it changed the rules, a reload for `SIGHUP` or a changed file.
- **Shared links opened.**

Reads are not in it: a dashboard refreshes every 15 seconds, and that is
no change.

#### Audit records

Every record says who acted, what kind it is and how it ended:

| Field | Values |
| --- | --- |
| `actor` | who acted |
| `actor_type` | `user`, `token`, `system` for tempeh itself, `anonymous` for nobody known, `mcp` for an [MCP client](#mcp-access-to-tempeh) acting as the person who allowed it |
| `audit_kind` | `change`, `sign-in`, `refused`, `automatic`, `view` |
| `outcome` | `success`, `denied`, `failure` |
| `remote` | the address a change, a sign-in or a refused request came from |
| `peer` | the proxy that connected, behind one listed in `trusted_proxies` |

The log systems get these fields with it, so a Graylog search such as
`stream:audit AND actor_type:user AND NOT outcome:success` works as well.

```json
{"action": "POST /api/bans", "status": 201, "remote": "198.51.100.7", "peer": "172.30.0.10", "user": "alice", "...": "..."}
```

**Where a request came from.** Behind a proxy (a login proxy, nginx, tempeh
itself forwarding the dashboard's host), list the proxy in
`trusted_proxies`. `remote` is then the person's address, and `peer` the
proxy that connected.

- `remote` is taken from `X-Forwarded-For` as the edge takes it: from the
  right, past the proxies listed, so a client cannot write itself a
  different one.
- A proxy not listed is `remote` itself, whatever it sends.
- Both are addresses without the port, and with
  `privacy.addresses: pseudonymize` their [pseudonyms](#privacy).
- Like the edge, the audit log takes `trusted_proxies` at the start.

#### Where the audit log is kept

```yaml
audit:
  path: /data/audit.jsonl   # default: audit.jsonl next to events.path; "-" keeps none
  max_size_mb: 50           # rotates here, keeping one older file: 100 MB a worker at most
```

- **Each worker writes its own file** (`audit.<node>.jsonl` with
  `cluster.node`), at once and nowhere in memory.
- **A read** takes the files of every worker in the directory, the newest
  first, and stops at the start of the window asked for.
- **With `cluster.redis`** the workers also share a stream of the last
  50 000 records, which is read instead, so workers on other hosts show up.
  When Redis does not answer, it reads this host's files and says so.
- **Older than the files** is in the log system the `audit` stream goes to.
  50 MB holds roughly 100 000 records.
- `audit` needs a restart.

#### The Audit page

- **Filters:** the window (1 h to 90 days), the kind with how many of each
  (all, changes, sign-ins, refused, automatic, and link views when there
  are some), who and what (both lists hold what the window has), and a
  search for any part of a record.
- **Each row** says when, who (a badge for a user, a token, tempeh itself or
  nobody known), what (the route and what it changed) and how it ended;
  *details* opens the whole record.
- **Refreshing:** it refreshes with the rest of the page while it shows the
  newest; a page further back stays as it is.
- **Links:** the filters stay in the address, so a link shows the same
  view.

### Prometheus and Grafana

```sh
docker compose --profile monitoring up -d --build   # + Prometheus and Grafana on http://localhost:3000 (admin/admin)
```

The **tempeh overview** dashboard is provisioned automatically. It shows
requests by decision and by client category, blocked share, shadow-mode
blocks, the top rules, top blocked clients and paths, top JA4 fingerprints,
rule evaluation latency, response classes and errors.

The screenshot comes from the demo, where every request arrives from one
address; that is why nearly everything ends up blocked.

<p align="center">
  <img src="./docs/grafana-dashboard.png" alt="Tempeh overview dashboard in Grafana: decisions, client categories, top rules, clients, paths and JA4 fingerprints" width="100%" />
</p>

#### Metrics

Prometheus scrapes `GET /metrics`, with no token unless
`admin.metrics_auth: true`.

| Metric | Labels / meaning |
|---|---|
| `tempeh_requests_total` | `action` (allow, challenge, tarpit, block), `category` (browser, ai_crawler, scanner, …) |
| `tempeh_rule_hits_total` | `rule`, `title`, `source`, `mode`: since the worker started; a reload keeps a rule's count by its id |
| `tempeh_shadow_blocks_total`, `tempeh_ban_hits_total`, `tempeh_concurrency_limited_total`, `tempeh_challenges_solved_total`, `tempeh_challenges_failed_total`, `tempeh_challenges_automated_total`, `tempeh_challenges_harder_total`, `tempeh_private_tokens_redeemed_total`, `tempeh_private_tokens_refused_total` | counters |
| `tempeh_responses_total` | `class` (2xx … 5xx) |
| `tempeh_evaluation_seconds` | histogram of rule evaluation time per request |
| `tempeh_upstream_errors_total`, `tempeh_engine_errors_total`, `tempeh_events_dropped_total` | counters |
| `tempeh_untrusted_forwarded_total` | requests with `X-Forwarded-For` or `Forwarded` from peers not in `trusted_proxies` |
| `tempeh_route_misses_total`, `tempeh_route_errors_total` | requests no route of their host took (answered 404); route conditions (`when`) that failed to evaluate |
| `tempeh_offender_bans_skipped_total` | repeat offenders left unbanned at `state.offender_bans.max_active` or `per_minute` (their reputation still blocks them) |
| `tempeh_onion_refused_total` | connections to `listen.onion` closed for want of a PROXY header naming a Tor circuit |
| `tempeh_notifications_sent_total`, `tempeh_notifications_failed_total`, `tempeh_notifications_dropped_total` | with `notify`: messages delivered to Apprise, not accepted, dropped with the queue full |
| `tempeh_tracked_clients`, `tempeh_tracked_swarms`, `tempeh_bans_active`, `tempeh_tarpit_in_flight`, `tempeh_kernel_blocklist_entries`, `tempeh_rules_loaded{source,mode}` | gauges |
| `tempeh_score_threshold_block`, `tempeh_score_threshold_tarpit`, `tempeh_score_threshold_challenge` | gauges: the score thresholds in effect (challenge 0: never by score) |
| `tempeh_tls_certificate_expiry_seconds` | `name`, `path`: when each certificate served expires (Unix time) |
| `tempeh_labyrinth_pages_total` | pages of the [labyrinth](#labyrinth) served: sent in by a rule, or a link of its pages followed |
| `tempeh_upstream_up` | `upstream`, `route` (the host and route name, empty for the main upstream and a backend), `backend`: 1 while the address answers, 0 while it is left out after a failure |
| `tempeh_upstream_in_flight` | the same labels: requests at the address whose responses are not done, on this worker |
| `tempeh_upstream_held` | the same labels and `state` (`drain`, `maintenance`): 1 while the address is held ([Draining and maintenance](#draining-and-maintenance)) |
| `tempeh_cluster_redis_up`, `tempeh_cluster_events_queued`, `tempeh_cluster_events_dropped_total` | with `cluster.redis`: the connection, and decisions waiting for or lost on the way to the shared stream |
| `tempeh_log_records_total`, `tempeh_log_spool_records`, `tempeh_log_spool_bytes`, `tempeh_log_output_up` | `output`, `type`: [log shipping](#log-shipping-syslog-gelf-loki) records by `result` (sent, failed, dropped), what a spool holds, whether the last delivery worked |
| `tempeh_top_requests` | `dimension` (clients, blocked_clients, rules, paths, blocked_paths, ja4), `key`: top N over the last 15 min |

**Top N without unbounded labels.** "Which clients, paths and fingerprints"
would be unbounded as normal Prometheus labels, so `tempeh_top_requests`
exists instead. tempeh keeps approximate top-N tables in fixed memory (the
Space-Saving algorithm) and exports only the current top
`stats.prometheus_top` entries (10) of the last
`stats.prometheus_top_window` (15m).

> [!TIP]
> Set `stats.prometheus_top` to 0 if client addresses must not end up in
> your metrics store. Set `admin.metrics_auth: true` if anything other than
> Prometheus can reach the admin port; Prometheus then scrapes with
> `authorization: {credentials_file: …}` containing the read token.

#### Stats as JSON

`GET /v1/stats?window=1h&step=5m&top=10` returns per-minute aggregates for
the last `stats.retention` (24 h):

- totals, a time series by action, categories and status classes;
- every top-N table, with `logins` and `login_failures` whole: every login
  endpoint, not only the top N;
- `countries`: the requests of every country seen, counted exactly, not only
  the top ones (at most 300 codes; empty for one host with `window=all`);
- without `host=`, the hosts with stats of their own (`hosts`) and their
  requests in the window (`host_requests`).

In Grafana, use it with the
[Infinity](https://grafana.com/grafana/plugins/yesoreyeram-infinity-datasource/)
plugin. `window` accepts Grafana's `${__range_s}`, and `all` for every day
kept. It also serves cron reports, or `tempeh ctl stats -window 6h`.

**Tokens.** Dashboards should use the read-only token
(`admin.read_token_file`, or `TEMPEH_READ_TOKEN`) or a [viewer
token](#tokens-with-a-role). It is accepted on every `GET` endpoint but
cannot ban, upload or change rules.

**Logs.** `events.jsonl` has one JSON object per request with the full
decision trace. To get decisions into Loki, Graylog or a SIEM, use
[log shipping](#log-shipping-syslog-gelf-loki), or point a collector
(Alloy, Vector, Filebeat) at the file.

### Tokens with a role

The admin token can do everything, so it belongs to `tempeh ctl` alone.
Everything else gets a token of its own, with the role it needs (the
[roles](#signing-in-and-roles) of the dashboard):

- Grafana or a status page: a `viewer`;
- a SOAR playbook that bans: an `operator`;
- a deploy pipeline that uploads rules: an `admin`.

```sh
tempeh ctl tokens add grafana -role viewer -ttl 90d   # shown once: keep it now
tempeh ctl tokens                                     # id, name, role, until when, by whom
tempeh ctl tokens rm 3f9a1c07                         # take it back
```

The dashboard's *configure* → *access* does the same for admins.

- **Only a hash is kept** (SHA-256, in `tokens.json` next to
  `state.bans_file`, or in Redis with `cluster.redis`), so the token is
  shown once, when it is made. Every worker takes it within
  `cluster.sync`.
- **Tokens look like** `tempeh_3f9a1c07_…`: the id after the prefix finds
  the token, which `tempeh ctl tokens rm` and the audit log name it by.
- **`-ttl`** (`30d`, `720h`) makes it stop working by itself; without one it
  works until taken back. The dashboard offers 90 days.
- **The audit log** names the token and its role for every change. A
  token that asks for more than its role is refused and recorded too.
- The admin and read tokens stay as they are: the admin token is an admin,
  the read token a viewer.

### Admin API reference

> [!TIP]
> Every `GET` endpoint takes the read-only token, or any [token with a
> role](#tokens-with-a-role). Give each script one with the role it needs;
> only `tempeh ctl` needs the admin token.

The table names the role a call takes; the admin token is an admin, the
read token a viewer. A token without the role gets 403, a missing or wrong
one 401.

| Endpoint | Role | Purpose |
|---|---|---|
| `GET /healthz` | none | health; 503 `draining` while the worker stops |
| `GET /metrics` | none, or viewer with `admin.metrics_auth` | Prometheus |
| `GET /v1/status` | viewer | counters, loaded rules, the workers, how they share their state, the upstream addresses, where the data is kept ([below](#what-the-status-says)) |
| `GET /v1/stats?window=&step=&top=&host=` | viewer | aggregates and top-N tables; `host=` for one host's own (404 when it has none), `hosts` lists the hosts that have them |
| `GET /v1/rules?source=` | viewer | rules with hit counters |
| `GET /v1/rules/{id}/source` | viewer | a loaded rule as its file has it, comments kept: a Sigma rule's file, a policy's entry; 404 for a built-in rule |
| `PATCH /v1/rules/{id}` `{"mode":"enforce"}` | operator | change a rule's mode (persisted): `rule_modes` in tempeh.yaml where it is [written](#written-into-tempehyaml), else the data directory; `""` goes back to the rule's own |
| `GET/POST /v1/policies`, `DELETE /v1/policies/{id}` | viewer / admin | the CEL rules added at runtime, with their source and why one does not load. `POST` takes one rule's YAML, `?mode=` `shadow` (default), `enforce`, `off`, `rule`, or `keep` (the mode of the rule it replaces; shadow if new). The same id replaces the rule |
| `POST /v1/reload` | admin | reload rules from disk; `restart` names what changed that only a restart takes up, `warnings` rules too costly for ordinary large requests |
| `POST /v1/logs/test` | admin | send every log output a test record; each output's state, counts and last error |
| `GET /v1/sigma` | viewer | uploaded rules |
| `POST /v1/sigma?mode=shadow` (YAML body) | admin | upload a rule, or replace the upload with its id; `?mode=` as for policies, `keep` included |
| `POST /v1/sigma/test?since=24h` (YAML body) | admin | dry-run a rule against recent traffic, or with `since` the event logs of every worker (up to 168h) |
| `DELETE /v1/sigma/{id}` | admin | delete an uploaded rule |
| `POST /v1/sigma/sync` | admin | fetch the newest SigmaHQ rules now (`sigma.sync`); the state is in `/v1/status` |
| `GET /v1/events?…` | viewer | recent decisions, newest first ([filters](#decision-filters)) |
| `GET /v1/events/history?cursor=&limit=` and the filters of `/v1/events` | viewer | decisions older than those in memory, from the log system ([below](#older-decisions-and-the-audit-log)) |
| `GET /v1/events/summary` | viewer | what the matching decisions in memory add up to, with the same filters: paths, blocked paths, rules, hosts, clients, networks, countries, user agents, JA4, actions and statuses |
| `GET /v1/events/{id}` | viewer | one decision with its trace |
| `GET /v1/events/{id}/trace` | viewer | the same as text, as `tempeh ctl why` prints it; the dashboard copies it |
| `POST /v1/events/{id}/share` | operator | a link that shows the decision to someone without the dashboard ([Sharing a decision](#sharing-a-decision)) |
| `POST /v1/shares` | operator | one link to several decisions |
| `GET /v1/shares`, `DELETE /v1/shares/{id}` | viewer / operator | the shared links that still work, without their tokens; withdraw one |
| `GET /v1/clients/{ip}` | viewer | a client's behaviour counters |
| `POST /v1/clients/{ip}/forgive`, `POST /v1/clients/{ip}/allow` | operator | forgive a client, or let it past every rule ([A misjudged client](#a-misjudged-client)) |
| `GET/POST /v1/bypass`, `DELETE /v1/bypass/{host}` | viewer / operator | the bypasses and *challenge everyone* in effect ([Bypass and under attack](#bypass-and-under-attack)) |
| `GET /v1/swarms?host=&top=` | viewer | the swarms of the last minute with the most clients, as this worker counts them; `ban` names the ban that blocks one |
| `GET /v1/costs?host=&top=` | viewer | the most expensive routes this worker learned |
| `GET /v1/logins` | viewer | each [login endpoint](#logins) with its window and the attempts, failures and accounts (up to 256) in it |
| `GET /v1/openapi` | viewer | the APIs of `openapi.apis`: where each document was found, its title, version and operations, when it was loaded, the last error, and how many endpoints were learned and how many of them the document lacks ([APIs (OpenAPI)](#apis-openapi)) |
| `GET /v1/openapi/endpoints?api=` | viewer | the endpoints the workers learned for an API from its traffic ([What clients use](#what-clients-use-discovery)) |
| `GET /v1/openapi/draft?api=` | viewer | what was learned, as an OpenAPI 3.1 document to download |
| `GET /v1/bots`, `PUT/DELETE /v1/bots/{category}` | viewer / admin | what happens to the bots of each category, and the bots tempeh knows |
| `GET/POST /v1/routes`, `DELETE /v1/routes/{host}` | viewer / admin | where hosts go |
| `GET/POST /v1/servers` | viewer / operator | the upstream addresses drained or in maintenance ([Draining and maintenance](#draining-and-maintenance)) |
| `GET/POST /v1/hosts`, `DELETE /v1/hosts/{name}` | viewer / admin | the names served |
| `GET/POST /v1/bans`, `DELETE /v1/bans/{id}` | viewer / operator | bans |
| `GET /v1/blocklist?since=&wait=30s` | viewer | kernel blocklist (long poll), used by `tempeh enforce` |
| `DELETE /v1/blocklist?prefix=` | operator | unblock an escalated client and reset its reputation |
| `GET/POST /v1/tokens`, `DELETE /v1/tokens/{id}` | admin | the [tokens made with a role](#tokens-with-a-role), never their hashes |
| `GET /v1/mcp/grants`, `DELETE /v1/mcp/grants/{id}` | admin | the [MCP grants](#grants) people gave clients, never their tokens; with `dashboard.mcp` |
| `GET /v1/audit?…` | admin | the [audit log](#audit-log), newest first ([below](#older-decisions-and-the-audit-log)) |

#### What the status says

`GET /v1/status` returns:

- the counters and the loaded rules;
- `nodes`: the workers with `cluster.node`, each with whether it runs, its
  `version`, `started` and last heartbeat or decision;
- `cluster`: how they share their state (`via` `redis` or `files`), whether
  Redis answers, the `cluster.sync` interval, and when this worker last
  synced;
- `upstreams`: the upstream addresses, each with its backend or route,
  weight, health check, whether it is in use, its requests in flight, its
  share during a slow start, and why and until when one is left out;
- `storage`: where the data is kept (files, Redis or memory, with the paths
  and keys);
- `greynoise` and `lookups`: each lookup turned on, whether it looks up
  (and why not), today's count and limit, and for a lookup the names the
  search takes of its answers.

#### Decision filters

`GET /v1/events` takes these, all optional and combined:

| Parameter | Matches |
| --- | --- |
| `action=` | `allow`, `challenge`, `tarpit`, `block`, or `shadow` for what shadow rules would have changed |
| `ip=` | an address or a network (`203.0.113.0/24`, `2001:db8:1::/64`) |
| `rule=`, `country=`, `host=`, `path=` | a rule, a country, a host, a path as the top-N tables list it |
| `asn=` | a network (`24940` or `AS24940`) |
| `category=` | a client category (`unknown` for none) |
| `status=` | a code (`404`) or a class (`4xx`) |
| `mcp=` | an endpoint or a call as *MCP calls* names it (`docs: tools/call search`) |
| `bot=`, `verified=` | the bot a client claims to be; `yes`, `no` (the check failed) or `unverifiable` |
| `api=`, `op=` | an API as `openapi.apis` names it; one of its operations as the trace names it (`GET /items/{id}`), or `unknown` for requests its document lacks |
| `backend=` | the route that took the request, as `req.backend` names it (`-` for the main upstream and unnamed routes; see [Routes and backends](#routes-and-backends)) |
| `q=` | a query in Lucene's syntax, as Graylog takes it ([Searching decisions](#searching-decisions)); one that does not parse is a 400 saying why |
| `limit=`, `before=` | the page size (50, up to 1000); `before=<request id>` returns the next page |

`X-Total-Count` and `X-Offset` give the matches in memory and the page's
position.

#### Older decisions and the audit log

**`GET /v1/events/history`** reads decisions older than those in memory
back from the log system
([events.history](#older-decisions-from-the-log-system)). It answers
`{source, events, cursor}` (source: graylog, loki, opensearch or
elasticsearch), newest first; `cursor=` goes on to older ones. 404 without
`events.history`, 502 when the log system fails, 429 while two searches
run.

**`GET /v1/audit?since=&until=&kind=&actor=&action=&q=&offset=&limit=`**
answers `{entries, total, kinds, actors, actions, source}`, newest first:

- `since=` is a time (RFC 3339) or how far back (`24h`, `7d`); `until=` a
  time;
- `kind=` is `change`, `sign-in`, `refused`, `automatic` or `view`;
- `actor=` and `action=` as the records name them, `q=` a part of a record;
- `limit=` 50, up to 500.

`kinds` counts each kind under the other filters; `actors` and `actions`
are those in the window. 404 without an audit file, 429 while two reads
run.

#### What the changes take

**Shares.** `POST /v1/events/{id}/share` takes
`{"ttl": "24h", "views": 1, "detail": "summary", "note": "..."}`, every
field optional (`views: 0`: until it expires). It answers 201 with the
`url`, shown only then.

`POST /v1/shares` takes
`{"filter": {"ip": "203.0.113.7", "action": "block"}, "limit": 10000}` and
the settings of `/v1/events/{id}/share`. The answer counts the decisions
(`count`) and the report's lines (`lines`). The filter takes `ip`, `asn`,
`country`, `host`, `path`, `rule`, `q`, `mcp`, `bot`, `api`, `op`, `backend`
(one of them at least), and `action`, `verified`, `category` and `status`,
which only narrow.

**Bypass.** `POST /v1/bypass` takes
`{"host": "all", "ttl": "1h", "mode": "", "reason": "…"}`. `host` is a host
name, `*.domain` or `all` (empty: all), `ttl` from 1m to 24h, and `mode`
empty for a bypass or `attack` to challenge everyone. `DELETE` ends it, 404
when the host has none.

**Bots.** `PUT /v1/bots/{category}` takes `{"action": "verified"}`
(`allow`, `verified`, `challenge` or `block`); `DELETE` leaves the category
to the rules. Rules come from `bots.categories` in tempeh.yaml
(`by: tempeh.yaml`), [written there](#written-into-tempehyaml) where tempeh
may, and the data directory.

**Routes.** `GET` lists the routes from tempeh.yaml (a host with a list has
one entry per route, in order, with its `name`, `path`, `strip_prefix`,
`methods`, `when`, `timeouts` and `backend`), the `backends` they name,
those kept in the data directory, and the main upstream. `POST` takes
`{"host": "app.example.com", "upstream": "https://app.provider.example", "send_host": "upstream", "tls_verify": "full"}`.
With tempeh.yaml [written](#written-into-tempehyaml), it sets
`routes.<host>` there, replacing a route of one address, and `DELETE` takes
the host's routes out of the file (409 for routes with conditions or a
backend).

**Servers.** `POST /v1/servers` takes
`{"address": "http://app-a:8080", "state": "drain", "reason": "…", "ttl": "2h", "force": false}`,
`state` `drain`, `maintenance` or `ready`. 404 for an address of no
upstream; 409 for the last address of an upstream that takes new requests,
unless `force`.

**Hosts.** `GET` lists `hosts` from tempeh.yaml and those kept in the data
directory. `POST` takes `{"names": ["shop.example.com", "*.example.org"]}`.
With tempeh.yaml [written](#written-into-tempehyaml), `POST` and `DELETE`
change `hosts` there; otherwise its names are fixed (409).

**Bans.** `POST /v1/bans` takes
`{"kind": "swarm", "value": "…", "ttl": "1h", "reason": "…"}` with kind
`ip`, `cidr`, `ja4` or `swarm`; a swarm value is the id, optionally with
`@host`. At most 50,000 bans are in effect (409 past that).

**Tokens.** `POST /v1/tokens` takes
`{"name": "grafana", "role": "viewer", "ttl": "90d"}` (`ttl` empty: until
taken back) and answers 201 with the `token`, shown only then.

---

## CLI

```
tempeh run       -config tempeh.yaml          start proxy + admin API
tempeh check     -config tempeh.yaml          validate config, policies, Sigma
tempeh simulate  -events data/events.jsonl [-policies new.yaml] [-sigma dir]
tempeh sigma     sync | lint <paths>
tempeh geoip     sync [-dest /data/dbip-country-lite.mmdb] [-url URL]   country database for client.country
tempeh enforce   -ports 80,443 [-url url,...] [-token-file] [-never cidr,...] [-dry-run]   kernel blocking (CAP_NET_ADMIN)
tempeh health                                  exit 0 if the admin API answers (for HEALTHCHECK)
tempeh version
tempeh ctl       status | stats [-window 1h] | rules [-hits] | rule <id> -mode enforce|shadow|off|default
                 reload (also the GeoIP database) | logs test | sigma ls|test [-since 24h]|add|rm|sync | events [-action block|tarpit|challenge|shadow] [-ip IP|CIDR] [-api NAME [-op OP|unknown]] [-backend NAME|-] [-rule] [-category] [-status 4xx] [-mcp] [-bot -verified yes|no|unverifiable] [-q text] [-older]
                 why <request-id> | client <ip> | forgive <ip> | allow <ip> | swarms [-host] | openapi [<api> [-draft]] | bans | ban <ip|cidr|ja4|swarm[@host]> [-ttl 1h] [-reason] | unban <id>
                 audit [-since 24h] [-kind change|sign-in|refused|automatic|view] [-actor] [-action] [-q text]
                 share <request-id> | -ip|-asn|-country|-host|-path|-rule|-q|-mcp|-bot|-api|-backend … [-limit 10000] [-ttl 24h] [-views 1] [-detail summary|technical] [-note text] | shares [rm <id>]
                 blocklist | unblock <ip|prefix> | hosts [add <name...> | rm <name>]
                 routes [add <host> <upstream> [-host upstream] [-tls-verify full|ignore_expiry|off] | rm <host> | show|versions <host> | plan|set <host> <file> | restore <host> <version>]
                 backends show|versions <name> | plan|set <name> <file> | restore <name> <version> | rm <name>
                 servers [drain|maintenance <address> [-reason text] [-for 2h] [-force] | ready <address>]
                 tokens [add <name> -role viewer|operator|admin [-ttl 90d] | rm <id>]
                 bots [<category> allow|verified|challenge|block|rules | known]
                 bypass|attack all|<host> -for 1h | bypass|attack off all|<host>
```

The `ctl` commands talk to the admin API. They use `TEMPEH_ADMIN_URL`
(default `http://127.0.0.1:9000`, or `-url`) and `TEMPEH_ADMIN_TOKEN` (or
`-token`); inside the container the token file `/data/admin.token` is used
automatically (`TEMPEH_ADMIN_TOKEN_FILE` names another). Add `-json` to get
raw output, and `tempeh ctl help` lists every command with its options.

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

---

## Configuration

Everything is configured in one YAML file. [`deploy/tempeh.yaml`](deploy/tempeh.yaml)
documents every key with its default. tempeh reloads it on `SIGHUP`,
`tempeh ctl reload`, or on its own with `watch_rules`.

A reload takes up:

| Area | Settings |
| --- | --- |
| Certificates | `tls` (but not `tls.reload`) |
| Rules | `policies`, `policies_dir`, `sigma`, `thresholds`, `rule_modes`, `bots.categories` |
| Where requests go | `routes`, `backends`, `upstream_allow`, `hosts`, `hide_response_headers` |
| Clients | `challenge` (but not `key_file` and `private_tokens`), `pages`, `visitor_cookie`, `limits.body`, `limits.session_cookies`, `costs.default`, `costs.routes`, `mcp`, `openapi` |
| Lists and alerts | `feeds.lists`, `integrations`, `greynoise`, `lookups`, `reports`, `notify`, `kernel.include_bans`, `share.max_ttl` |
| The dashboard | `dashboard` (roles, hosts, actions, headers; but not `listen`, `auth` and `oidc`, except `oidc.ask_name`), `write_config` |

Everything else is read once at the start and needs a restart, such as
`listen.https`, `upstream_timeout.response`, `login.endpoints` or
`state.max_clients`. The reload names each such setting that changed (in
the log, in `tempeh ctl reload`, on the dashboard), on every reload until
the restart.

| Section | What it controls |
| --- | --- |
| **`listen`** | HTTP/HTTPS listeners, HTTP/3 (QUIC) on the HTTPS port, the PROXY protocol, an onion service (`listen.onion`) |
| **`tls`** | certificates: one per site, picked by SNI, renewals picked up without a restart |
| **`upstream`** | where allowed requests go: one address or several, with `upstream_fail_timeout`, `upstream_health`, `upstream_timeout` and `upstream_balance` (see [Several upstreams](#several-upstreams), [Timeouts](#timeouts) and [Balancing](#balancing)); `upstream_sni_from_host` for a proxy that keeps its own certificates, `upstream_tls_verify` for an expired or self-signed one |
| **`routes`, `backends`** | hosts, and requests picked by path, method or a CEL condition, that go elsewhere than `upstream`; named sets of addresses routes share (see [Routes and backends](#routes-and-backends)); `guarded` on what the dashboard writes, and `upstream_allow` for what those may reach anyway |
| **`hosts`, `hide_response_headers`** | the names tempeh serves (others get 421); the response headers taken out so the software behind stays unnamed |
| **`write_config`, `rule_modes`, `bots.categories`** | whether changes made on the dashboard or through the admin API go into this file; the modes of rules by id; what to do with each category of bots (see [Written into tempeh.yaml](#written-into-tempehyaml)) |
| **`cluster`** | this worker's name when several share `/data` or Redis, how often they sync, and the Redis server for workers on several hosts |
| **`admin`** | admin API address, admin and read-only tokens, `metrics_auth` |
| **`trusted_proxies`, `ja4_header`** | who may set `X-Forwarded-For`, for the requests tempeh checks and for the addresses in the [audit log](#audit-log); JA4 from a TLS terminator in front |
| **`geoip`** | `client.country` from a trusted header (`CF-IPCountry`) or a MaxMind-format country database |
| **`feeds`** | address lists for rules (`client.feeds`): a service's by `preset` or your own, fetched every `every`; `lists` can be changed on the dashboard, and a list with `key: <service>` is fetched with that service's key (see [Address lists](#address-lists)) |
| **`integrations`** | `dir`: definition files of services (their keys, the hosts those go to, their lists), besides the built-in ones (see [Integrations](#integrations)) |
| **`greynoise`** | GreyNoise lookups of suspicious clients for rules (`client.greynoise`): `enabled`, `daily_limit`, `min_score`, `cache`; set on the dashboard too; the key only from the dashboard or `TEMPEH_GREYNOISE_KEY` (see [GreyNoise](#greynoise)) |
| **`lookups`** | other services' lookups for rules (`client.lookups`), per service id: `enabled`, `daily_limit`, `min_score`, `cache`; all off by default; set on the dashboard too (see [Lookups](#lookups)) |
| **`reports`** | `abuseipdb`: reports of enforced blocks for an attack (`enabled`, `dry_run`, `daily_limit`, `cooldown`, `comment`, `rules`); off, and a dry run, by default; set on the dashboard too (see [Reports to AbuseIPDB](#reports-to-abuseipdb)) |
| **`verify_crawlers`, `bots`** | verification of bot claims: published address lists, reverse DNS, Web Bot Auth agents |
| **`policies`, `policies_dir`, `sigma`, `watch_rules`** | rule paths, where rules added at runtime go, Sigma categories, level scores, field mapping, overrides, SigmaHQ sync, automatic reload |
| **`thresholds`, `challenge`, `tarpit`** | score thresholds (challenge off, tarpit 50, block 80), challenge method, difficulty (growing with the score) and wait, Privacy Pass issuers, clearance lifetime and key, tarpit delay and capacity |
| **`pages`** | the look and texts of the challenge, blocked and error pages, their languages, which upstream errors get tempeh's page, overrides per host |
| **`auth`** | answering auth requests from nginx, Traefik or Caddy (off by default) |
| **`state`** | tracked clients, reputation half-life, block penalty, bans and rule-mode files, and bans for [repeat offenders](#repeat-offenders) |
| **`events`** | event log path, size, ring buffer, sampling, header and query redaction; `history`: where older decisions are read back from (Graylog, Loki, OpenSearch or Elasticsearch; see [Older decisions from the log system](#older-decisions-from-the-log-system)) |
| **`audit`** | the audit file for `tempeh ctl audit` and `/v1/audit`: path (next to `events.path` by default) and `max_size_mb` (see [Audit log](#audit-log)) |
| **`robots`** | robots.txt enforcement: on/off, how long a host's file is kept, how many hosts |
| **`labyrinth`** | the pages `action: labyrinth` answers with: how long each is held, links per page, a corpus of one's own (see [Labyrinth](#labyrinth)) |
| **`swarms`, `visitor_cookie`** | grouping requests by fingerprint per host, counting clients per network (the IPv6 /48, the /24 of a cloud), and the visitor cookie that shows who comes back |
| **`mcp`** | MCP endpoints: auth, origins, clients, methods, tools, message size and rate |
| **`openapi`** | the APIs checked against their OpenAPI documents (found on the upstream, a URL or a file) and whose endpoints are learned |
| **`limits`** | read timeout, body buffering, per-client concurrency cap, body limits per host, session cookies |
| **`kernel`** | escalation threshold and TTL, kernel entry limit, ranges never escalated |
| **`notify`** | apprise-api URL or key, events, batching, attack threshold; set on the dashboard too, where the server, destinations and key are kept as secrets (see [Alerts](#alerts-apprise)) |
| **`logging`** | stderr level and format; outputs to syslog, GELF, JSON lines and Loki |
| **`privacy`** | `addresses`: keep them, or pseudonymize them in what tempeh keeps, ships and shows (see [Privacy](#privacy)) |
| **`stats`** | retention, top-N size, which top-N tables go to Prometheus, hosts with stats of their own |
| **`dashboard`** | listener for the built-in web dashboard (off by default), signing in through a login proxy or OpenID Connect, roles by group, and its actions, and its [MCP server](#mcp-access-to-tempeh), and the documentation it serves under `docs/` (`docs_dir`, `docs_url`) |
| **`fail_open`** | let requests through on internal errors (default `true`) |

Environment variables override the file where secrets or per-deployment values belong:

| Variable | Purpose |
| --- | --- |
| `TEMPEH_CONFIG` | config file path |
| `TEMPEH_UPSTREAM` | upstream URL; several comma separated |
| `TEMPEH_UPSTREAM_TLS_VERIFY` | `upstream_tls_verify`: `full`, `ignore_expiry` or `off` |
| `TEMPEH_NODE` | this worker's name (`cluster.node`) |
| `TEMPEH_REDIS_URL` | `cluster.redis.url`, password included |
| `TEMPEH_TRUSTED_PROXIES`, `TEMPEH_PROXY_PROTOCOL` | `trusted_proxies` (comma-separated) and `listen.proxy_protocol` (`true`/`false`) |
| `TEMPEH_ADMIN_TOKEN` | admin token (otherwise generated in `/data/admin.token`) |
| `TEMPEH_READ_TOKEN` | read-only token for dashboards and the enforcer |
| `TEMPEH_APPRISE_URL`, `TEMPEH_APPRISE_URLS` | apprise-api address and stateless Apprise URLs |
| `TEMPEH_GREYNOISE_KEY` | GreyNoise's API key (`greynoise`); wins over one set on the dashboard |
| `TEMPEH_<ID>_KEY` | a service's key, such as `TEMPEH_ABUSEIPDB_KEY` (see [Integrations](#integrations)); wins over one set on the dashboard |
| `TEMPEH_DASHBOARD_USER_HEADER`, `TEMPEH_DASHBOARD_DEFAULT_USER` | `dashboard.user_header` (the header your login proxy names the user in) and `dashboard.default_user` |
| `TEMPEH_DASHBOARD_AUTH`, `TEMPEH_DASHBOARD_GROUPS_HEADER` | `dashboard.auth` (`proxy` or `oidc`) and `dashboard.groups_header` (see [Signing in and roles](#signing-in-and-roles)) |
| `TEMPEH_OIDC_ISSUER`, `TEMPEH_OIDC_CLIENT_ID`, `TEMPEH_OIDC_CLIENT_SECRET` | `dashboard.oidc.issuer`, `.client_id` and `.client_secret` |
| `TEMPEH_DASHBOARD_DOCS_URL` | `dashboard.docs_url`: where the dashboard's *docs* link goes (your own docs; tempeh's README by default) |
| `TEMPEH_ADMIN_URL`, `TEMPEH_ADMIN_TOKEN_FILE` | where `tempeh ctl` finds the admin API (default `http://127.0.0.1:9000`) and its token |

---

## Running it for real

A checklist for production. All options are documented in
[`deploy/tempeh.yaml`](deploy/tempeh.yaml).

### TLS and JA4

Point `tls.cert`/`tls.key` at real certificates, or one per site (see
[Several sites](#several-sites-one-certificate-each)). tempeh must terminate
TLS itself to compute JA4.

If something else terminates TLS (a CDN or load balancer), set
`trusted_proxies`. If that component can compute JA4 (e.g. the
nginx/HAProxy JA4 modules), set `ja4_header` too.

### Never expose the admin API

Bind it to localhost or an internal network. It is authenticated with a
token, but it can ban and unban.

### Plain TCP, never Multipath TCP

Go listens with MPTCP by default where the kernel has it. tempeh's
listeners (edge, admin API, dashboard) turn it off, and the module's
`godebug multipathtcp=0` keeps it off for any other socket.

CVE-2026-98432, a Linux TCP bug that gives remote root, was shown through an
MPTCP listener. The bug itself is in the kernel's IPv4 TCP code: keep the
host's kernel current, whatever listens on it.

### Start in shadow mode

Put anything you're not sure about in shadow mode, then compare
`tempeh ctl events -action shadow` and `tempeh simulate` against real
traffic.

### Shared addresses

Behaviour and reputation are tracked per IP (per /64 for IPv6). Many users
behind one NAT share a reputation, so keep `block_penalty` moderate if that
applies to you.

Someone holding a large IPv6 allocation (a /48) can rotate through many
/64s, and a scraper in a cloud through its IPv4 addresses. tempeh also
counts each client's network (the /48, and the /24 of a hosting network,
see [Networks](#networks)) and the [swarms](#swarms) of clients that look
alike, so the next address meets what the others earned; the default rules
that act on it (`network-rotation`, `network-reputation`) start in shadow
mode. An internet provider's IPv4 range is not counted: it is many
households.

### Fail-open

With `fail_open: true` (the default), an internal error lets the request
through rather than taking your site down, and a rule that errors (a
header it reads left out) is skipped.

With `false`, such a rule counts as matched if it is enforced and blocks,
tarpits or challenges, so a client can't make it fail on purpose.

**A request too large for a rule's cost limit** counts as matched by it
either way, if the rule blocks, tarpits, challenges or sends to the
labyrinth: the client sizes the request, and a few dozen kilobytes of
padding in a cookie would otherwise switch the rule off. In shadow mode
it counts towards what enforcing would do. A rule that scores or allows
is skipped then. The trace names the rule and its cost limit, and the
rule tester counts such a request as matched. A route's `when` past its
cost limit refuses the request rather than letting it fall to the route
after it.

The shipped rules stay within their limits for a request of 8 KB in its
path, query and cookie each, more than common proxies take in a line.
One of your own that would not (a long regex over the whole path) is
named when the rules load: in the log, in `tempeh check`, in the answer
to a reload (`ctl reload`, the dashboard): make its costly part wait
behind a cheap condition.

### Slow clients

| Limit | Default | What it bounds |
| --- | --- | --- |
| `limits.buffer_body` | 64 KiB | request bodies up to this are received completely before anything goes upstream; of larger ones, this much is read first |
| `limits.read_timeout` | 60 s | every request must arrive within it; 0 sets no bound, also not on a visitor that stops sending its body |
| `limits.max_inflight_per_client` | 256 | requests in flight for one client; beyond that it gets 429 |

Raise the timeout if you accept large uploads over slow links. Raise the cap
if many users share one address and you can't set `trusted_proxies`.

### HTTP/3 behind a CDN

tempeh can serve [HTTP/3](#http3) itself as the first hop
(`listen.http3`). Clients that offer HTTP/3 use it only where the endpoint
announces it (`Alt-Svc` or a DNS HTTPS record), and fall back to TCP
otherwise.

Whatever terminates HTTP/3 in front of tempeh (Cloudflare, nginx with
`listen 443 quic`) forwards plain HTTP to it, so QUIC and QPACK never reach
tempeh. Don't let anything on the host answer UDP 443 *past* tempeh. Kernel
blocks cover UDP as well.

### What gets stored

Events redact:

- credentials in headers: those in `events.redact_headers`, and any whose
  name contains token, secret, password, apikey, auth, session, credential
  or signature;
- cookie values;
- query parameters whose names look secret (`events.redact_query_params`),
  also inside URLs: a parameter that holds a URL (`to=`, `next=`), and the
  `Referer`.

Secrets inside the path itself (`/reset/<token>`) are stored as they are.

---

## Project layout

```text
.
├── cmd/tempeh/           CLI: run · ctl · check · simulate · sigma · geoip · enforce · health · version
├── internal/             the packages below (importable only from this module)
├── policies/             default CEL policies
├── rules/sigma/          local Sigma rules; SigmaHQ rules are synced into sigmahq/
├── deploy/               tempeh.yaml, tempeh.local.yaml (go run), nginx.conf (demo site), docs-nginx.conf, lb/ (HAProxy, nginx, Traefik, Caddy), monitoring
├── docs/                 logo, screenshots and the documentation site's stylesheet
├── scripts/demo.sh       sends normal and malicious requests
├── scripts/rollout.sh    updates the workers one at a time
├── scripts/docs.sh       makes this README into the documentation site (with docs.awk)
├── scripts/fuzz.sh       runs every fuzz target, one after another
├── scripts/landmask.go   the dashboard's world map, and countrymask.go its countries
├── mkdocs.yml            the documentation site's pages and theme
├── Makefile              build, test, vet, bench, fuzz, sigma-sync, check, docker, demo
├── Dockerfile            build → distroless runtime, plus the enforcer and docs targets
├── compose.yml.example   HAProxy + two tempeh workers + nginx; profiles monitoring · kernel · notify · docs
├── CHANGELOG.md, SECURITY.md
└── setup.sh              asks how tempeh should run here and writes compose.yml, config/ (tempeh.yaml in config/tempeh/) and .env
```

<details>
<summary><strong>Packages</strong></summary>

<br/>

| Package | Role |
|---|---|
| `cmd/tempeh` | CLI entry point |
| `internal/edge` | listeners (HTTP/1.1, HTTP/2, HTTP/3), TLS + ClientHello capture, proxying, tarpit, challenges |
| `internal/certs` | certificates by SNI, reloaded when the files change |
| `internal/fingerprint` | ClientHello parser and JA4 (verified against Wireshark, also over QUIC), HTTP/2 frames, HTTP/1.1 header order, TCP SYN |
| `internal/classify` | User-Agent categories, UA/TLS consistency, header hash |
| `internal/clientmeta` | OAuth Client ID Metadata Documents for the MCP server: the client_id URL checked, the document fetched from public addresses only, cached and validated |
| `internal/engine` | request model, scoring, decision traces |
| `internal/body` | request body inspection while streaming (form, multipart, JSON, XML) |
| `internal/policy` | CEL policies |
| `internal/sigma` | Sigma compiler (conditions, modifiers, field mapping), the Aho–Corasick prefilter, correlation rules |
| `internal/state` | per-client counters (bounded), bans, hosts, routes, tokens and the other settings made at runtime |
| `internal/events` | ring buffer and JSONL event log; reading the other workers' logs |
| `internal/history` | decisions older than the ring, read back from Graylog, Loki, OpenSearch or Elasticsearch: one pager over their search APIs, a cursor by the time each sorts by |
| `internal/search` | the decisions search: Lucene's query syntax as Graylog reads it, matched against decisions and turned into the part Graylog can match itself |
| `internal/audit` | the audit log: records normalized (who, kind, outcome), written per worker, read back newest first across workers |
| `internal/flock` | file locks between workers that share `/data` |
| `internal/cluster` | state shared with workers on other hosts: counters, sets, secrets, the decision and audit streams |
| `internal/redis` | a small Redis/Valkey client (RESP2, TLS, ACL users, pipelining) |
| `internal/stats` | per-minute aggregates and top-N tables for reporting |
| `internal/verify` | verification of crawler claims: address lists, reverse DNS, Web Bot Auth |
| `internal/kernel` | nftables enforcer (`tempeh enforce`) |
| `internal/notify` | alerts through Apprise (batching, attack detection) |
| `internal/api` | admin API, the dashboard, and the MCP server with its OAuth endpoints |
| `internal/config` | tempeh.yaml: defaults, environment, checks |
| `internal/confedit` | changes tempeh.yaml as a person would: the one key or list item rewritten, every comment and blank line around it kept, each edit checked as data, written under a lock with the version before kept |
| `internal/cost` | what a route costs the upstream: fixed and learned |
| `internal/explain` | the decision trace as text (`ctl why`, the dashboard) |
| `internal/feed` | address lists for rules (Spamhaus DROP, Tor exits, ...): lines, CSV and JSON, a service's key in a header or the path, changed in place on reload |
| `internal/intel` | the services tempeh asks about clients, as definition files (built in, and `integrations.dir`): their keys, the hosts those may go to, their lists |
| `internal/greynoise` | how to ask GreyNoise about a client and read its answer; the lookups run on `internal/lookup` |
| `internal/lookup` | lookups of suspicious clients at a service: any service with a lookup in its definition (reading its answer into typed fields), a queue, most suspicious first, a daily limit, the service's allowance spread over its time, and a cache, shared through Redis, never on a request's path |
| `internal/report` | reports to AbuseIPDB of enforced blocks for an attack: the categories rules name, a queue, the check before each report, a cooldown per address and a daily limit shared through Redis, a dry run |
| `internal/netguard` | where tempeh does not connect on an admin's say-so: itself, link-local and cloud metadata (routes and lists set on the dashboard) |
| `internal/geo` | countries and networks from MaxMind-format databases |
| `internal/labyrinth` | the labyrinth's pages: a word chain from a corpus, pages made from a seed |
| `internal/login` | login endpoints: attempts and failures per client, account and swarm |
| `internal/logship` | log shipping to syslog, GELF, Loki and JSON lines, with a spool |
| `internal/mcp` | MCP endpoints: matching, JSON-RPC parsing, their own checks |
| `internal/oidc` | OpenID Connect sign-in for the dashboard (code flow with PKCE, ID token checks) |
| `internal/onion` | the addresses tor gives an onion service's visitors: one client per circuit |
| `internal/openapi` | OpenAPI documents: loading, checking requests, learning endpoints, drafts |
| `internal/page` | the challenge, blocked and error pages, their themes and languages |
| `internal/privacy` | pseudonyms of client addresses, with a key that moves on every day |
| `internal/privacypass` | Privacy Pass tokens (RFC 9576 to 9578): challenges, verification, issuer keys |
| `internal/robots` | each host's robots.txt, for the crawlers that claim to honour it |
| `internal/share` | shared links to decisions |
| `internal/swarm` | swarms of clients that look alike, and the networks clients rotate through |
| `internal/bench` | the evaluation benchmark (`make bench`) |

</details>

---

## Development

```sh
go test -race ./...                           # unit and integration tests
TEMPEH_TEST_REDIS=redis://localhost:6379 go test ./internal/cluster/   # against Redis or Valkey
go run ./cmd/tempeh run -config deploy/tempeh.local.yaml
make sigma-sync && make bench                 # evaluation cost with all rules
scripts/fuzz.sh                               # every fuzz target, 30s each (FUZZTIME=10m for longer)
```

`make vet` runs `gofmt` and `go vet`, and `make check` validates the
repository's policies and rules with `deploy/tempeh.local.yaml`. Two tests
run only when asked:

- `TEMPEH_NETNS_TEST=1` proves the kernel blocks really drop packets, from a
  client in a network namespace (needs root, iproute2 and curl);
- `TEMPEH_SIGMA_CORPUS=<dir>` compiles a checkout of the SigmaHQ repository
  and reports how much of it loads.

**Performance.** With the default policies plus all 88 SigmaHQ webserver
rules, evaluation takes about 100 µs per request on one core
(`make bench`). The Aho–Corasick prefilter of the Sigma rules took about
30% off it; most of what is left is the CEL policies.

### Fuzzing

Everything tempeh reads from a client byte by byte has a fuzz target
(`func Fuzz…` in a `fuzz_test.go`):

- the ClientHello and its reassembly from TCP reads;
- the first frames of an HTTP/2 connection, and the saved SYN;
- the PROXY protocol header;
- request bodies of every type (plain and gzip-compressed);
- MCP messages, and the structured fields of HTTP message signatures;
- request paths and hosts, the target of a challenge's redirect, and
  robots.txt.

Besides not crashing, each one checks a property:

- a body gives the same verdict however its writes are cut and whether or
  not it is compressed;
- an MCP message names the same method and tool to tempeh as to a server
  that reads keys exactly;
- a robots.txt pattern matches what the same pattern as a regular
  expression matches;
- a redirect never leaves the site.

The fuzzer saves an input that fails under `testdata/fuzz/<target>/` in the
package. Commit it, and `go test` runs it from then on.
`scripts/fuzz.sh body` runs only the targets of packages whose path
contains `body`.

### Coming from Python or JavaScript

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

### Documentation site

The documentation is this README, made into a site with
[Material for MkDocs](https://squidfunk.github.io/mkdocs-material/):
`scripts/docs.awk` turns every section into a page, and `mkdocs.yml` puts
the pages in order.

```sh
scripts/docs.sh serve                          # preview at http://127.0.0.1:8000, in Docker
scripts/docs.sh build                          # the site in build/site
docker build --target docs -t tempeh-docs .    # the site served by nginx on port 80
docker build --build-arg DOCS=off .             # the image without the site the dashboard serves
```

A new `##` section in this README needs its page in `mkdocs.yml`'s nav;
`scripts/docs.sh` stops if one is missing.

**Diagrams** are ```mermaid blocks in this README (GitHub draws them too).
`docs/assets/diagrams.js` draws them on the site in its colours, and opens
them and the screenshots larger on a click.

**Nothing from elsewhere.** The site loads nothing from other hosts: the
font, the search and the diagram renderer (mermaid, pinned by its checksum)
come with it, and its nginx sends a Content-Security-Policy that allows
nothing else.

**Caching.** Browsers keep Material's files, whose names carry a hash.
Everything else they ask for again on each load (a `304` while it has not
changed), so a new version never meets the last one's stylesheet.

**Hosting it.** Answer yes to the documentation in `./setup.sh` (with a
name, tempeh serves it through a route to the `docs` service), or use the
`docs` profile of `compose.yml.example`.

The pages live at `/architecture/` and link to each other relatively, so the
site also works under a path of another site. In front of it, for example in
nginx:

```nginx
location = /docs { absolute_redirect off; return 301 /docs/; }
location /docs/ {
    absolute_redirect off;            # redirects stay relative: no scheme or port of nginx's own
    proxy_pass http://docs:80/;       # the trailing slash takes /docs/ off
    proxy_redirect / /docs/;
}
```

Only the 404 page links from the root; for it, build the image with
`--build-arg DOCS_SITE_URL=https://example.com/docs/`.

> [!NOTE]
> Material for MkDocs reaches its end of life in May 2027. Its successor,
> [Zensical](https://zensical.org), reads the same `mkdocs.yml`.

---

## Tech stack

| Component | Technology |
| --- | --- |
| Language | Go 1.27, standard library HTTP server and `httputil.ReverseProxy`; HTTP/3 and QUIC from [quic-go](https://github.com/quic-go/quic-go) |
| Policies | [cel-go](https://github.com/google/cel-go) with the strings, network, sets and lists extensions |
| Detections | [Sigma](https://sigmahq.io) compiled by tempeh's own engine, with an Aho–Corasick prefilter and correlation rules; [SigmaHQ](https://github.com/SigmaHQ/sigma) web rules |
| Search | Lucene's query syntax as Graylog and Kibana read it (the classic query parser's rules), parsed and matched by tempeh's own fuzzed parser; for older decisions rendered as a Graylog query, a LogQL selector with label filters, or an OpenSearch/Elasticsearch bool filter |
| Fingerprinting | [JA4](https://github.com/FoxIO-LLC/ja4) from the raw ClientHello (and for QUIC from crypto/tls's ClientHelloInfo); the HTTP/1.1 header order; HTTP/2 frames in Akamai's fingerprint format, header blocks read with [x/net/http2/hpack](https://pkg.go.dev/golang.org/x/net/http2/hpack); forward-confirmed reverse DNS |
| Sign-in and tokens | OpenID Connect (code flow with PKCE) and Privacy Pass (RFC 9576 to 9578), both verified with the standard library only |
| APIs | OpenAPI 3.0 and 3.1 documents, checked with tempeh's own JSON Schema validator (standard library only) |
| Kernel | nftables (`nft -f`, interval sets with timeouts, prerouting at priority raw) |
| Alerts | [apprise-api](https://github.com/caronc/apprise-api) |
| Log shipping | syslog (RFC 5424, RFC 3164, RFC 5425 TLS, RFC 6587 framing), GELF 1.1, Loki push API, JSON lines; read back through Graylog's search API, Loki's query_range and the _search API of OpenSearch 2 and 3 and Elasticsearch 8 and 9 |
| Reporting | Prometheus text exposition, Space-Saving top-N, Grafana 12 dashboard |
| Container | distroless static (non-root, read-only); Alpine with nftables for the enforcer |
| Deployment | Docker Compose |

---

## Releases and security

Tempeh follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and
[CHANGELOG.md](CHANGELOG.md) lists what each release changed. To see what you
run, look in the dashboard's header, or use `tempeh version`, `tempeh ctl
status` or `GET /v1/status`.

To report a vulnerability, follow [SECURITY.md](SECURITY.md) and please don't
open a public issue.

---

## Licenses

Tempeh is under the [MIT License](LICENSE). What it uses or ships from others
keeps its own license:

- **JA4:** the TLS client fingerprint is from
  [FoxIO](https://github.com/FoxIO-LLC/ja4) (BSD 3-Clause). The other JA4+
  fingerprints (JA4H, JA4S, …) are under the FoxIO License, which restricts
  commercial use, and are not implemented here.
- **SigmaHQ rules:** these are under the Detection Rule License (DRL) 1.1.
  `tempeh sigma sync` keeps the license file next to the downloaded rules.
- **Martian Mono:** the dashboard's font is by
  [Evil Martians](https://github.com/evilmartians/mono), under the SIL Open
  Font License 1.1
  ([`internal/api/dashboard/fonts/OFL.txt`](internal/api/dashboard/fonts/OFL.txt)).
- **Flags:** the dashboard's country flags are from
  [country-flag-icons](https://github.com/catamphetamine/country-flag-icons)
  (MIT, [`internal/api/dashboard/flags/LICENSE.txt`](internal/api/dashboard/flags/LICENSE.txt)).
- **World map:** the dashboard's dotted world is
  [Natural Earth](https://www.naturalearthdata.com/)'s land (public domain),
  by way of [world-atlas](https://github.com/topojson/world-atlas) 2.0.2.
  [`scripts/landmask.go`](scripts/landmask.go) reduces it to a mask of
  2-degree cells in
  [`internal/api/dashboard/map.js`](internal/api/dashboard/map.js).
- **Countries on the map:** Natural Earth's too (v5.1.2), made by
  [`scripts/countrymask.go`](scripts/countrymask.go) into
  [`internal/api/dashboard/countries.js`](internal/api/dashboard/countries.js)
  and, finer for zooming in, `world-1.js` and `world-05.js`.
- **GeoIP:** country lookups use
  [maxminddb-golang](https://github.com/oschwald/maxminddb-golang) (ISC). No
  database ships with tempeh; DB-IP's Lite databases require attribution
  (CC BY 4.0).

---

## Support

tempeh is built and maintained as a labour of love. If it keeps unwanted traffic away from your services, a small tip keeps the lights on:

<a href="https://ko-fi.com/0x3e4" target="_blank"><img height="36" src="https://storage.ko-fi.com/cdn/kofi1.png" alt="Buy me a coffee on Ko-fi" /></a>

A star on the [GitHub repo](https://github.com/0x3e4/tempeh) is just as welcome, and so are bug reports and pull requests.

<br>

<div align="center">
Made with ❤ in Austria
</div>
