# Configuration

Everything is configured in one YAML file. [`deploy/tempeh.yaml`](../deploy/tempeh.yaml)
documents every key with its default. tempeh reloads it on `SIGHUP`,
`tempeh ctl reload`, or on its own with `watch_rules`.

A reload takes up:

| Area | Settings |
| --- | --- |
| Certificates | `tls` (but not `tls.reload`) |
| Rules | `policies`, `policies_dir`, `rule_sources`, `rule_hub`, `sigma`, `thresholds`, `rule_modes`, `rule_exceptions`, `bots.categories` |
| Where requests go | `features`, `routes`, `backends`, `upstream_allow`, `hosts`, `hide_response_headers`, `onion_location`, `nel`, `network`, `page_scripts`, `waiting_room`, `cache` |
| Clients | `challenge` (but not `key_file` and `private_tokens`), `pages`, `agent_canary`, `visitor_cookie`, `limits.body`, `limits.session_cookies`, `costs.default`, `costs.routes`, `mcp`, `openapi`, `markdown`, `agent_search` (but not `dir`) |
| Lists and alerts | `feeds.lists`, `integrations`, `lookups`, `reports`, `edge_push`, `notify`, `anomalies`, `kernel.include_bans`, `share.max_ttl` |
| The dashboard | `dashboard` (roles, hosts, actions, headers; but not `listen`, `auth`, `oidc` and `mcp.listen`, except `oidc.ask_name`), `write_config`, `backup.daily` |

Everything else is read once at the start and needs a restart, such as
`listen.https`, `upstream_timeout.response`, `login.endpoints` or
`state.max_clients`. The reload names each such setting that changed (in
the log, in `tempeh ctl reload`, on the dashboard), on every reload until
the restart.

| Section | What it controls |
| --- | --- |
| **`listen`** | HTTP/HTTPS listeners, HTTP/3 (QUIC) on the HTTPS port, the PROXY protocol, an onion service (`listen.onion`, and `onion_location` to point Tor Browser to it; see [Onion services](onion-services-tor.md#point-tor-browser-to-it)) |
| **`tls`** | certificates: one per site, picked by SNI, renewals picked up without a restart; `require_post_quantum` for the hosts whose clients must agree a [post-quantum](post-quantum.md#requiring-it) key exchange |
| **`upstream`** | where allowed requests go: one address or several, with `upstream_fail_timeout`, `upstream_health`, `upstream_timeout` and `upstream_balance` (see [Several upstreams](quick-start.md#several-upstreams), [Timeouts](routes-and-backends.md#timeouts) and [Balancing](routes-and-backends.md#balancing)); `upstream_sni_from_host` for a proxy that keeps its own certificates, `upstream_tls_verify` for an expired or self-signed one, `upstream_post_quantum` to refuse a classical handshake ([Post-quantum TLS](post-quantum.md#requiring-it)) |
| **`routes`, `backends`** | hosts, and requests picked by path, method or a CEL condition, that go elsewhere than `upstream`; named sets of addresses routes share (see [Routes and backends](routes-and-backends.md#routes-and-backends)); `guarded` on what the dashboard writes, and `upstream_allow` for what those may reach anyway |
| **`features`** | whole features turned off: off, a feature does not run and the dashboard, the API, the MCP tools and `tempeh ctl` show nothing of it (see [Turning features off](#turning-features-off)) |
| **`waiting_room`** | how many visitors a host takes while its waiting room is open (`tempeh ctl wait`), how long an idle one keeps its place, per host; `auto`: opening it by itself when the upstream is overloaded; `events`: for a time; `rooms`: for some paths, `except`: paths that never wait (see [Waiting room](waiting-room.md#waiting-room)) |
| **`nel`** | ask browsers to report what fails on the way to the sites (Network Error Logging), shown under *status* (see [Network errors](network-errors.md#network-errors-browsers-report)) |
| **`network`** | gRPC calls passed on as gRPC: HTTP/2 to the upstream, bodies that stream from the start, tempeh's own answers as a gRPC status; what the upstream is told of the client (its country, `True-Client-IP`, a pseudo IPv4); for every host or one (see [Network](network.md#network)) |
| **`page_scripts`** | ask a sample of browsers what the sites' pages load, scripts and where they send data; learn it per host and alert on a new origin (see [Page scripts](page-scripts.md#page-scripts)) |
| **`markdown`** | the hosts whose pages an AI agent that asks (`Accept: text/markdown`) gets as Markdown, and the Content-Signal sent with them (see [Markdown for agents](markdown-for-agents.md#markdown-for-agents)) |
| **`agent_search`** | the hosts AI agents may search at `/.well-known/search`, and how tempeh crawls them for it: pages, depth, rate, how often (see [Search for agents](search-for-agents.md#search-for-agents)) |
| **`cache`** | the hosts whose answers tempeh keeps when the upstream makes them public, rules that keep or bypass paths, the memory it takes, and how long a kept answer stands in for a failing upstream (see [Caching](caching.md#caching)) |
| **`hosts`, `hide_response_headers`** | the names tempeh serves (others get 421); the response headers taken out so the software behind stays unnamed |
| **`write_config`, `rule_modes`, `bots.categories`** | whether changes made on the dashboard or through the admin API go into this file; the modes of rules by id; what to do with each category of bots (see [Written into tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml)) |
| **`rule_exceptions`** | where a rule is wrong, by its id: CEL that takes its matches there (see [Exceptions](policies-cel.md#exceptions)) |
| **`backup`** | where snapshots of tempeh.yaml and the added rules are kept, the daily one, how many automatic ones (see [Backup and restore](backup-and-restore.md#backup-and-restore)) |
| **`cluster`** | this worker's name when several share `/data` or Redis, how often they sync, and the Redis server for workers on several hosts |
| **`admin`** | admin API address, admin and read-only tokens, `metrics_auth` |
| **`trusted_proxies`, `proxy_proof`, `proxy_lists`, `ja4_header`, `origin_lock`** | who may set `X-Forwarded-For` (addresses, or a CDN by name, `cloudflare`, `cloudfront`, `fastly` or `bunny`, for its ranges, with the proof that a request came through your account, and its list refreshed while tempeh runs once the proof is required), for the requests tempeh checks and for the addresses in the [audit log](reporting-and-grafana.md#audit-log); JA4 from a TLS terminator in front; the hosts only to be reached through those (see [Behind a CDN](behind-a-cdn.md#lock-the-origin)) |
| **`geoip`** | `client.country` from a trusted header (`CF-IPCountry`) or a MaxMind-format country database |
| **`feeds`** | address lists for rules (`client.feeds`): a service's by `preset` or your own, fetched every `every`; `lists` can be changed on the dashboard, and a list with `key: <service>` is fetched with that service's key (see [Address lists](sigma-rules.md#address-lists)) |
| **`integrations`** | `dir`: definition files of services (their keys, the hosts those go to, their lists), besides the built-in ones (see [Integrations](sigma-rules.md#integrations)) |
| **`lookups`** | the services' lookups for rules (`client.lookups`), per service id (`greynoise`, `abuseipdb`, ...): `enabled`, `daily_limit`, `min_score`, `cache`; all off by default; set on the dashboard too (see [Lookups](sigma-rules.md#lookups)) |
| **`reports`** | `abuseipdb`: reports of enforced blocks for an attack (`enabled`, `dry_run`, `daily_limit`, `cooldown`, `comment`, `rules`); off, and a dry run, by default; set on the dashboard too (see [Reports to AbuseIPDB](sigma-rules.md#reports-to-abuseipdb)) |
| **`edge_push`** | bans of addresses for a list at the CDN (Cloudflare, Fastly or AWS WAF), which refuses them at its edge: `mode` (`off`, `dry_run`, `on`), `cloudflare` (`account_id`, `list_id`, `token_file`), `fastly` (`service_id`, `acl_id`, `token_file`) or `aws_waf` (`ipv4_set`, `ipv6_set`, `credentials_file`), `sources`, `min_ttl`, `max_entries`, `max_adds_per_hour`, `never`, `resync`; off by default (see [Blocking at the CDN](blocking-at-the-cdn.md#blocking-at-the-cdn)) |
| **`verify_crawlers`, `bots`** | verification of bot claims: published address lists, reverse DNS, Web Bot Auth agents |
| **`policies`, `policies_dir`, `sigma`, `watch_rules`** | rule paths, where rules added at runtime go, Sigma categories, level scores, field mapping, overrides, SigmaHQ sync, automatic reload |
| **`rule_sources`** | rules taken from others by themselves: tempeh's own or the community's by `preset`, or a signed file of someone else's; off without a source; set on the dashboard too (see [Subscribing to rules](subscribing-to-rules.md#subscribing-to-rules)) |
| **`rule_hub`** | shares this tempeh's own rules with your others: the `host` they reach it at, a `name`, the `packs`, `inbox` to take rules from them; off without a host; set on the dashboard too (see [Sharing rules between your own tempehs](subscribing-to-rules.md#sharing-rules-between-your-own-tempehs)) |
| **`thresholds`, `challenge`, `tarpit`** | score thresholds (challenge off, tarpit 50, block 80; `thresholds.hosts` for hosts with their own; also on the dashboard, see [The score thresholds](changing-things-from-the-dashboard.md#the-score-thresholds)), challenge method, difficulty (growing with the score) and wait, Privacy Pass issuers, clearance lifetime and key, tarpit delay and capacity |
| **`pages`** | the look, layout (`template`, a contact card, a footer) and texts of the challenge, blocked and error pages, their languages, which upstream errors get tempeh's page, what they take from each site's own look, overrides per host |
| **`agent_canary`** | the notice to AI agents on what tempeh refuses, and how long a client that follows it is banned (see [The agent canary](ai-bots-and-agents.md#the-agent-canary)) |
| **`auth`** | answering auth requests from nginx, Traefik or Caddy (off by default) |
| **`state`** | tracked clients, reputation half-life, block penalty, bans and rule-mode files, and bans for [repeat offenders](how-a-decision-is-made.md#repeat-offenders) |
| **`events`** | event log path, size, ring buffer, sampling, header and query redaction; `history`: where older decisions are read back from (Graylog, Loki, OpenSearch or Elasticsearch; see [Older decisions from the log system](log-shipping-syslog-gelf-loki.md#older-decisions-from-the-log-system)) |
| **`audit`** | the audit file for `tempeh ctl audit` and `/v1/audit`: path (next to `events.path` by default) and `max_size_mb` (see [Audit log](reporting-and-grafana.md#audit-log)) |
| **`robots`** | robots.txt enforcement: on/off, how long a host's file is kept, how many hosts; a host's own robots.txt lines (`hosts`) |
| **`labyrinth`** | the pages `action: labyrinth` answers with: how long each is held, links per page, a corpus of one's own (see [Labyrinth](ai-bots-and-agents.md#labyrinth)) |
| **`swarms`, `visitor_cookie`** | grouping requests by fingerprint per host, counting clients per network (the IPv6 /48, the /24 of a cloud), and the visitor cookie that shows who comes back |
| **`login`** | the [login endpoints](logins.md#logins) watched for credential stuffing: `window`, `long_window` (each swarm over a day), and per endpoint its path, account field, what tells a failed login, an identity provider preset and `concurrency`; `sessions`: following the sessions good logins start (`ttl`, an identity provider's callback `paths`); `unusual`: learning each account's good logins and flagging one from a new country, a data centre or Tor (see [Unusual logins](logins.md#unusual-logins)) |
| **`mcp`** | MCP endpoints: auth, origins, clients, methods, tools, message size and rate |
| **`openapi`** | the APIs checked against their OpenAPI documents (found on the upstream, a URL or a file) and whose endpoints are learned |
| **`limits`** | read timeout, body buffering, per-client concurrency cap, body limits per host, session cookies |
| **`kernel`** | escalation threshold and TTL, kernel entry limit, ranges never escalated |
| **`notify`** | apprise-api URL or key, events, batching, attack threshold; set on the dashboard too, where the server, destinations and key are kept as secrets (see [Alerts](alerts-apprise.md#alerts-apprise)) |
| **`anomalies`** | `signal`: rules read what was learned of each host's traffic as `anomaly.*`; off by default (see [Anomalies](anomalies.md#in-rules)) |
| **`logging`** | stderr level and format; outputs to syslog, GELF, JSON lines and Loki |
| **`privacy`** | `addresses`: keep them, or pseudonymize them in what tempeh keeps, ships and shows (see [Privacy](privacy.md#privacy)) |
| **`stats`** | retention, top-N size, which top-N tables go to Prometheus, hosts with stats of their own |
| **`dashboard`** | listener for the built-in web dashboard (off by default), signing in through a login proxy (`proxy_proof`: [with a secret](signing-in-and-roles.md#the-login-proxys-secret)) or OpenID Connect, roles by group, and its actions, and its [MCP server](mcp-access-to-tempeh.md#mcp-access-to-tempeh), and the documentation it serves under `docs/` (`docs_dir`, `docs_url`) |
| **`fail_open`** | let requests through on internal errors (default `true`) |

## Turning features off

`features` turns a whole feature off, for a deployment that does not
want it at all. Every feature is on unless set `false` here.

```yaml
features:
  waiting_room: false
  cache: false
```

Off, a feature does not run. The dashboard shows nothing of it (its page,
its buttons, its settings), and the admin API, the MCP tools and
`tempeh ctl` refuse it with 404. Its own section is still checked and
kept, so turning it on again finds it as written.

`features` is set only in tempeh.yaml, by hand: a
[restore](backup-and-restore.md#backup-and-restore) and the workers'
config stream leave it as it is. A reload takes it up; a dashboard open
then shows the change when it is loaded again.

Each worker reads its own file. In a cluster, set the same `features` on
every worker: one that still has a feature on runs it, and writes what it
shares with the others.

| Key | What goes |
| --- | --- |
| `waiting_room` | every [waiting room](waiting-room.md#turned-off): by hand, by load, by event, per path |
| `cache` | the [response cache](caching.md#turned-off), its purges and what it kept |
| `markdown` | pages as [Markdown for agents](markdown-for-agents.md#turned-off) |
| `agent_search` | [search for agents](search-for-agents.md#turned-off) and its crawler |
| `page_scripts` | the [page-scripts inventory](page-scripts.md#turned-off) and its alerts |

Environment variables override the file where secrets or per-deployment values belong:

| Variable | Purpose |
| --- | --- |
| `TEMPEH_CONFIG` | config file path |
| `TEMPEH_UPSTREAM` | upstream URL; several comma separated |
| `TEMPEH_UPSTREAM_TLS_VERIFY` | `upstream_tls_verify`: `full`, `ignore_expiry` or `off` |
| `TEMPEH_NODE` | this worker's name (`cluster.node`) |
| `TEMPEH_REDIS_URL` | `cluster.redis.url`, password included |
| `TEMPEH_TRUSTED_PROXIES`, `TEMPEH_PROXY_PROTOCOL` | `trusted_proxies` (comma-separated) and `listen.proxy_protocol` (`true`/`false`) |
| `TEMPEH_ADMIN_TOKEN` | admin token (otherwise generated in `/data/admin.token`); under 32 characters gets a warning |
| `TEMPEH_READ_TOKEN` | read-only token for dashboards and the enforcer |
| `TEMPEH_APPRISE_URL`, `TEMPEH_APPRISE_URLS` | apprise-api address and stateless Apprise URLs |
| `TEMPEH_GREYNOISE_KEY` | GreyNoise's API key (its lookups and lists); wins over one set on the dashboard |
| `TEMPEH_<ID>_KEY` | a service's key, such as `TEMPEH_ABUSEIPDB_KEY` (see [Integrations](sigma-rules.md#integrations)); wins over one set on the dashboard |
| `TEMPEH_DASHBOARD_USER_HEADER`, `TEMPEH_DASHBOARD_DEFAULT_USER` | `dashboard.user_header` (the header your login proxy names the user in) and `dashboard.default_user` |
| `TEMPEH_DASHBOARD_AUTH`, `TEMPEH_DASHBOARD_GROUPS_HEADER` | `dashboard.auth` (`proxy` or `oidc`) and `dashboard.groups_header` (see [Signing in and roles](signing-in-and-roles.md#signing-in-and-roles)) |
| `TEMPEH_OIDC_ISSUER`, `TEMPEH_OIDC_CLIENT_ID`, `TEMPEH_OIDC_CLIENT_SECRET` | `dashboard.oidc.issuer`, `.client_id` and `.client_secret` |
| `TEMPEH_DASHBOARD_DOCS_URL` | `dashboard.docs_url`: where the dashboard's *Docs* link goes (your own docs; tempeh's README by default) |
| `TEMPEH_ADMIN_URL`, `TEMPEH_ADMIN_TOKEN_FILE` | where `tempeh ctl` finds the admin API (default `http://127.0.0.1:9000`) and its token |

---

