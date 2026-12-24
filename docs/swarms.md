# Swarms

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
| `cost_1m` | what the swarm's requests cost in the last minute (see [Costs](costs.md#costs)) | | |

## The default swarm rules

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

## Coming back: the visitor cookie

Scrapers keep no state across addresses, people do. tempeh gives every
browser that loads a page a visitor cookie (`tempeh_visit`, or
`visitor_cookie.name`) and sees who sends it back: `client.returning` for
the request, `swarm.returning` for the swarm. A scraper that takes every
request through another address never shows a valid one, even if it keeps
a cookie jar.

- **No id in it:** only when it was issued, sealed with tempeh's key and
  bound to the client's network (/24, /64), TLS software, User-Agent
  and host, like the [challenge's clearance](challenges.md#the-clearance-cookie),
  for HTTP/2 and HTTP/3 each. Two people in one network with
  the same browser get the same binding. The upstream never sees it.
- **Only page loads** get it (navigations, as for the error pages), and
  only responses a shared cache can't store (`Cache-Control` without
  `public` or `s-maxage`): a CDN in front keeps caching your pages.
- **Not in auth-request mode,** where the proxy answers the client.
- **Its name** follows the rules of the clearance's (see
  [Challenges](challenges.md#challenges)) and must differ from it. A new name applies on
  reload, and every visitor counts as new once.

## A swarm's reputation

Each new address of a rotating scraper starts with a clean reputation; its
swarm doesn't. `swarm.blocked` is the share of the swarm's requests tempeh
blocked or challenged in the last minute, `swarm.penalty` what its clients
earned, decaying like their own. A place in the waiting room, or the
challenge while everyone is challenged, does not count: it stops people as
it stops anyone. A swarm with a penalty stays in memory
while it is idle, so a scraper that pauses doesn't come back clean either.

```yaml
  - id: swarm-reputation
    when: >
      swarm.blocked > 0.5 && swarm.rate_1m >= 30 && swarm.ips_1m >= 10
      && !client.returning && !client.bot_verified && !mcp.endpoint
    action: challenge
    mode: shadow
```

## Networks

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

## Watching and banning swarms

<p align="center">
  <img src="dashboard-swarms.png" alt="The Swarms table in the dashboard: clients that look alike, grouped per host, with how many there are, how widely they crawl, and how much was refused" width="100%" />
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

## Where swarms fall short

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

