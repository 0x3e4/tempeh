<p align="center"><img width="120" src="logo.svg" alt="Tempeh logo" /></p>

# Tempeh

> A self-hosted security gateway that knows who it is talking to. tempeh sits in front of your reverse proxy, recognises clients by their TLS fingerprint, behaviour and reputation, scores every request with CEL policies and Sigma rules, and drops repeat offenders in the Linux kernel.

For every request tempeh decides whether to **allow**, **challenge**, **slow down (tarpit)** or **block** it, and it records why. One static Go binary sits between the internet and nginx, Caddy or Traefik. Nothing leaves your host.

---

<p align="center">
  <img src="dashboard.png" alt="Tempeh's built-in dashboard: the overview with figures for the window, the traffic chart and a world map of where the requests come from" width="100%" />
</p>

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
   only counts from Google's own addresses, and a false one is refused.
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
  headers, DTDs) as they stream, and rules see the field names. SQL and
  scripts in values are [a sign](policies-cel.md#injection-in-values) that
  adds points once you enforce its rules, not a filter, and a few rules know single exploits. Handling hostile
  input stays the application's job.

How it compares with CrowdSec, BunkerWeb, SafeLine, Anubis, Coraza and
Cloudflare, and where they are ahead: [How tempeh compares](comparison.md#how-tempeh-compares).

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
| **Client identity** | JA4 from the raw ClientHello (verified against Wireshark, also over QUIC), the HTTP/2 fingerprint, HTTP/1.1 header order and case, the header set, the TCP SYN, and the User-Agent in 9 categories. A User-Agent its stacks contradict is caught, and the TCP and TLS round trips give away proxies that relay TCP. [More](client-signals.md#client-signals) |
| **Verified bots and AI agents** | Claims checked against the address lists OpenAI, Anthropic, Perplexity, Google, Bing and others publish, reverse DNS and Web Bot Auth signatures. Training, search, user fetches and agents are told apart, borrowed names challenged, robots.txt enforced (with lines of your own added to a site's file where you want), and the requests of AI agent attack frameworks such as ARTEX and HexStrike blocked. [More](ai-bots-and-agents.md#ai-bots-and-agents) |
| **Behaviour & reputation** | Counters for the last minute and a decaying reputation per IPv4 address or IPv6 /64, per swarm, per IPv6 /48 and per /24 of a cloud, in bounded memory, so rotating addresses doesn't start clean. A visitor cookie without an id tells people who come back from scrapers. [More](swarms.md#swarms) |
| **Networks and lists** | `client.asn`, `client.hosting`, address lists from Spamhaus, abuse.ch, FireHOL and others by preset, and what GreyNoise, AbuseIPDB, ipapi.is or Shodan say of suspicious addresses, looked up in the background. For those who want it, attacks it blocked go to AbuseIPDB. [More](sigma-rules.md#address-lists) |
| **Onion services** | Every tor circuit is a client of its own: one visitor's ban, reputation or solved challenge takes nobody else along. Your clear-web site points Tor Browser there, past the exit nodes. [More](onion-services-tor.md#onion-services-tor) |

### What tempeh checks

| | |
| --- | --- |
| **Risk scoring** | Every matching rule adds points: tarpit at 50, block at 80. `allow`, `block`, `tarpit`, `challenge` and `labyrinth` rules can still decide outright. [More](how-a-decision-is-made.md#how-a-decision-is-made) |
| **CEL policies** | Type-checked when loaded, cost-limited per request, with regex (RE2), lists, sets and CIDR functions. 96 default policies included, among them rules for exploits in the wild and for SQL or scripts in values. [More](policies-cel.md#policies-cel) |
| **Subscribed rules** | tempeh's own rules, a team's or a community's, signed and kept up to date without a new image. New ones start in shadow, and a change to a rule you enforce waits for you. [More](subscribing-to-rules.md#subscribing-to-rules) |
| **Community rules** | rules others wrote for WordPress and the like, each read by a person and signed. They only ever watch until you enforce them. One of yours goes there as a pull request, from the dashboard. [More](subscribing-to-rules.md#rules-from-the-community) |
| **Shared rules** | one tempeh as the source of your others: rules you write on it reach them within minutes, privately, each with a token you can take back. They can send rules up, which run only once you take them. [More](subscribing-to-rules.md#sharing-rules-between-your-own-tempehs) |
| **Sigma rules** | 141 of the 142 SigmaHQ webserver/proxy rules compile, `sigma.sync` keeps them current, and one Aho–Corasick pass skips what can't match. Correlation rules, uploads, tests against recent traffic, reloads without a restart. [More](sigma-rules.md#sigma-rules) |
| **Rate limits** | Any rule can count, `rate: {limit: 10, window: 1m}`, per client or per whatever a CEL expression says. [More](policies-cel.md#counting-with-rate) |
| **Request bodies** | Form, multipart, JSON and XML checked as they stream (chunked and gzip too): field count, nesting, part headers, denied names, DTDs. A violation cuts the body off. [More](request-bodies.md#request-bodies) |
| **Logins** | Credential stuffing seen across accounts, clients and swarms before the upstream hashes a password, slow swarms over a day too, and the sessions the logins start, handed to another device or used by a harvester. Each account's usual places are learned, and a login from a country, a data centre or Tor new to it, or farther from its last one than anyone travels, is flagged, its session too. Presets for Keycloak, Authentik and AD FS. Accounts are pseudonyms; nobody is locked out for good. [More](logins.md#logins) |
| **MCP servers** | OAuth-aware 401s, Origin against DNS rebinding, JSON-RPC validation, allowed methods and tools, and a rate per session; added and changed on the dashboard. [More](mcp-servers.md#mcp-servers) |
| **APIs** | Requests checked against the API's OpenAPI document, which tempeh finds itself. Endpoints are learned from the traffic, and an API without a document gets a draft. [More](apis-openapi.md#apis-openapi) |
| **Safe rollout** | Shadow mode with a verdict per rule from a week of what it would have done enforced, per-rule modes (`enforce`, `shadow`, `off`), `simulate` replays and `sigma test` dry runs. [More](running-it-for-real.md#when-a-rule-in-shadow-is-ready) |
| **Anomalies** | tempeh learns each host's normal traffic per hour of the day, from its good requests only, and says when it leaves it: floods, waves of errors, visitors from networks it never saw, a site whose visitors fell away. What an attack's requests share and good ones do not comes as a rule to test. Rules can read it as `anomaly.*`. [More](anomalies.md#anomalies) |
| **Attacks** | What was refused, and what got past that a rule saw, gathered into attacks: one actor, one kind, one host, with who, where and how it went in a sentence and its requests over time. What got past comes first, then what is new. [More](attacks.md#attacks) |
| **Page scripts** | Visitors' browsers report every script a page runs and every address it sends data to. tempeh learns what each site loads and alerts on a new origin: a skimmer, a changed third-party script. [More](page-scripts.md#page-scripts) |

### How tempeh answers

| | |
| --- | --- |
| **Challenges** | A proof of work that grows with the risk, browser checks against automation, a wait for browsers without JavaScript, and Privacy Pass on Safari. The cookie is bound to network, JA4 and User-Agent. Pages in your site's look, set or read off each site itself, in three layouts (one with a contact card), in 11 languages, and error pages for your services' 404s and 5xx. [More](challenges.md#challenges) |
| **Waiting room** | When more visitors come than a host can serve, it takes as many as it can, at the pace you set, and the others wait their turn on a page, in the order they came, one ticket an address; scripts are told when to come back. A switch per host, like challenging everyone, by itself when the upstream is overloaded, or set for a launch; a checkout or a login can have a room of its own. [More](waiting-room.md#waiting-room) |
| **Caching** | What the upstream makes public, and the paths you name, are given from memory: a page asked by many at once goes upstream once, and a kept answer stands in while the upstream is down. Behind the rules, never what sets a cookie or asks with one. [More](caching.md#caching) |
| **Markdown for agents** | An agent that asks for Markdown gets a site's pages as Markdown, once the rules let it through: the content without menus and scripts, links absolute, hidden text left out, a Content-Signal only when you set one. [More](markdown-for-agents.md#markdown-for-agents) |
| **Search for agents** | Agents search a site's content at `/.well-known/search` in one request: tempeh crawls the hosts you name as an anonymous visitor, robots.txt followed, and answers with the pieces of pages that match (BM25), through the same rules as every request. [More](search-for-agents.md#search-for-agents) |
| **Labyrinth** | A crawler that takes what it was refused can be sent into generated pages instead. [More](ai-bots-and-agents.md#labyrinth) |
| **Bans and kernel blocking** | Bans for repeat offenders that double. A separate `tempeh enforce` container (only `CAP_NET_ADMIN`) drops them with nftables before the TCP handshake: port-scoped, expiring, updated incrementally. Behind Cloudflare, Fastly or CloudFront, tempeh can hand the bans on to a list there, which refuses them at its edge. [More](kernel-blocking.md#kernel-blocking) |
| **Edge protection** | HTTP/3 as the first hop, with Retry under load and no replayable 0-RTT; read timeouts, small bodies buffered, a concurrency cap per client, a tarpit, and responses withheld that would leak memory through a session cookie. Behind a CDN (Cloudflare, CloudFront, Fastly and Bunny by name), only your own account names the client, and what goes round it is refused. [More](behind-a-cdn.md#prove-it-is-your-account) |
| **Bypass and under attack** | One click, or `tempeh ctl`, for a host or all of them: stop enforcing, or challenge everyone. Both end by themselves. |
| **Sharing a decision** | A link that shows one decision to someone without the dashboard, such as the visitor it refused, with the address masked. It opens once or as often as chosen, and a chat app's preview doesn't use it up. [More](sharing-a-decision.md#sharing-a-decision) |

### Running it

| | |
| --- | --- |
| **Routes** | A host's requests go to named backends by path, method, header or country, with health checks and failover, least-connections, slow start and sticky visitors, prefixes taken off, timeouts per route, and addresses drained from the dashboard. Edited on the dashboard too, checked before they are saved. [More](routes-and-backends.md#routes-and-backends) |
| **gRPC** | Calls stream both ways through the rules, over HTTP/2 to the upstream (h2c too), and what tempeh refuses reaches the client as a gRPC status with its reference. [More](network.md#grpc) |
| **Auth requests** | nginx `auth_request`, Traefik `forwardAuth` and Caddy `forward_auth` ask tempeh about each request and keep forwarding it themselves. [More](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy) |
| **Updates without downtime** | Several workers share bans, rules, decisions, counters and reputation, through the data volume or Redis, and `scripts/rollout.sh` updates them one at a time. [More](several-workers-updates-without-downtime.md#several-workers-updates-without-downtime) |
| **Dashboard** | Built in and read-only unless you turn on changes, which go into tempeh.yaml itself. OpenID Connect or your login proxy, which can prove itself with a secret, viewer, operator and admin roles, a Lucene search, live updates and an audit log, in English, German, Spanish, French and Chinese. [More](built-in-dashboard.md#built-in-dashboard) |
| **Backup and restore** | Snapshots of tempeh.yaml and the added rules, by hand and daily, set against the setup now and put back a section at a time, comments and all, checked before anything is written. [More](backup-and-restore.md#backup-and-restore) |
| **MCP access** | Claude and other MCP clients read tempeh, ban, challenge, open a waiting room or purge a host's cache for operators who allow it, and propose a rule's mode, a new rule in shadow, a stricter bot category, lower thresholds, a waiting-room event or a wide ban that a person confirms, through tempeh's own OAuth 2.1 server: PKCE, audience-bound tokens, consent on the dashboard, nothing that turns protection off unasked. [More](mcp-access-to-tempeh.md#mcp-access-to-tempeh) |
| **Reporting** | Prometheus metrics, a JSON stats API with top-N tables, a provisioned Grafana dashboard and a JSONL decision log for your SIEM. [More](reporting-and-grafana.md#reporting-and-grafana) |
| **Post-quantum TLS** | Every client that can gets a post-quantum key exchange (`X25519MLKEM768`), over HTTPS and HTTP/3. Each request says which one it got and whether its hello could do better, for the search, rules, the statistics and log shipping, the status page shows how tempeh's own connections to the upstream, Redis and the log system fare, and a host or upstream can require it. [More](post-quantum.md#post-quantum-tls) |
| **Network errors** | Browsers report what failed before it reached tempeh: names that did not resolve, certificates swapped on the way, resets and timeouts. [More](network-errors.md#network-errors-browsers-report) |
| **Alerts** | Escalations, attacks starting and ending, anomalies, and reload failures to ~100 services through Apprise, batched and safe with attacker-controlled text. [More](alerts-apprise.md#alerts-apprise) |
| **Log shipping** | Decisions, the audit trail and tempeh's own log to syslog, Graylog (GELF), Loki or any JSON-lines collector; older decisions read back from Graylog, Loki, OpenSearch or Elasticsearch. [More](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki) |
| **Privacy** | Credentials and secret-looking parameters redacted, only cookie names kept, no telemetry. `privacy.addresses: pseudonymize` puts a keyed hash, its key changed daily, in place of every client address. [More](privacy.md#privacy) |
| **Footprint** | A distroless image, about 15 MB to pull, non-root on a read-only filesystem. About 0.2 ms per request with every rule loaded. |

---

