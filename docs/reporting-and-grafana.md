# Reporting and Grafana

What tempeh tells you besides the dashboard: an audit log of who changed
what, Prometheus metrics with a Grafana dashboard that comes provisioned,
tokens with a role for the admin API, and the API itself.

## Audit log

Who changed what, who signed in, what was refused, and what tempeh did by
itself. The dashboard's *Audit* page, `tempeh ctl audit` and
`GET /v1/audit` read it. [Log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki)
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
  what was changed: bans and unbans, bypasses, rule modes and exceptions, rules and Sigma
  rules, hosts, routes, server states, bot rules, tokens, shared links,
  reloads. A change that failed is there too.
- **Sign-ins and sign-outs** to the dashboard, refused ones with why.
- **Refused requests:** a missing or wrong token, a role too small, the
  dashboard asked without the [login proxy's
  secret](signing-in-and-roles.md#the-login-proxys-secret) (once a minute at
  most, with how many).
- **What tempeh did by itself:** repeat offenders banned, clients moved to
  the kernel blocklist, a response withheld, the scheduled Sigma sync when
  it changed the rules, a reload for `SIGHUP` or a changed file.
- **Shared links opened.**

Reads are not in it: a dashboard refreshes every 15 seconds, and that is
no change.

### Audit records

Every record says who acted, what kind it is and how it ended:

| Field | Values |
| --- | --- |
| `actor` | who acted |
| `actor_type` | `user`, `token`, `system` for tempeh itself, `anonymous` for nobody known, `mcp` for an [MCP client](mcp-access-to-tempeh.md#mcp-access-to-tempeh) acting as the person who allowed it |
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
  `privacy.addresses: pseudonymize` their [pseudonyms](privacy.md#privacy).
- Like the edge, the audit log takes `trusted_proxies` at the start.

### Where the audit log is kept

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

### The Audit page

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

## Prometheus and Grafana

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
  <img src="grafana-dashboard.png" alt="Tempeh overview dashboard in Grafana: decisions, client categories, top rules, clients, paths and JA4 fingerprints" width="100%" />
</p>

### Metrics

Prometheus scrapes `GET /metrics`, with no token unless
`admin.metrics_auth: true`.

| Metric | Labels / meaning |
|---|---|
| `tempeh_requests_total` | `action` (allow, challenge, tarpit, block), `category` (browser, ai_crawler, scanner, …) |
| `tempeh_rule_hits_total` | `rule`, `title`, `source`, `mode`: since the worker started; a reload keeps a rule's count by its id |
| `tempeh_shadow_blocks_total`, `tempeh_ban_hits_total`, `tempeh_concurrency_limited_total`, `tempeh_challenges_solved_total`, `tempeh_challenges_failed_total`, `tempeh_challenges_automated_total`, `tempeh_challenges_harder_total`, `tempeh_private_tokens_redeemed_total`, `tempeh_private_tokens_refused_total` | counters |
| `tempeh_responses_total` | `class` (2xx … 5xx) |
| `tempeh_markdown_total` | `outcome`: what was done with an answer an agent asked [Markdown](markdown-for-agents.md#markdown-for-agents) for (`converted`, `native`, `not_html`, `too_large`, `unread`, `busy`) |
| `tempeh_cache_total` | `outcome`: what the [cache](caching.md#seeing-it) did for a request on a host it keeps (`hit`, `miss`, `expired`, `revalidated`, `updating`, `stale`, `bypass`, `dynamic`) |
| `tempeh_cache_collapsed_total` | requests that waited for another of the same address on its way upstream, and got its answer |
| `tempeh_cache_bytes`, `tempeh_cache_entries` | gauges: the memory the answers kept take (`of`: `used`, `max`), and how many |
| `tempeh_evaluation_seconds` | histogram of rule evaluation time per request |
| `tempeh_upstream_errors_total`, `tempeh_engine_errors_total`, `tempeh_events_dropped_total` | counters |
| `tempeh_untrusted_forwarded_total` | requests with `X-Forwarded-For` or `Forwarded` from peers not in `trusted_proxies` |
| `tempeh_route_misses_total`, `tempeh_route_errors_total` | requests no route of their host took (answered 404); route conditions (`when`) that failed to evaluate |
| `tempeh_offender_bans_skipped_total` | repeat offenders left unbanned at `state.offender_bans.max_active` or `per_minute` (their reputation still blocks them) |
| `tempeh_tls_link_post_quantum` | gauge: `kind` (`upstream`, `redis`, `oidc`, `logs`, `history`, `lookup`, `report`, `alert`, `edge_push`), `target`: whether the latest handshake of a TLS connection the worker opened itself was [post-quantum](post-quantum.md#tempehs-own-connections), 1 or 0 |
| `tempeh_edge_push_entries`, `tempeh_edge_push_held`, `tempeh_edge_push_list_ok` | gauges, with [`edge_push`](blocking-at-the-cdn.md#blocking-at-the-cdn): bans for the CDN's list, those held back by `reason`, and whether the list could be used at the last look (1 or 0). Every worker counts the same bans, so take `max`, not `sum`; of `tempeh_edge_push_list_ok` take `min` |
| `tempeh_edge_push_listed`, `tempeh_edge_push_waiting`, `tempeh_edge_push_overdue`, `tempeh_edge_push_overdue_seconds` | gauges: tempeh's entries on the list, changes that wait by `op` (`add`, `remove`), entries that should have been gone for ten minutes, and how long ago the first of them should. Take `max` |
| `tempeh_edge_push_writes_total` | counter: changes this worker asked the CDN for, by `op` and `result` (`taken`, `refused`) |
| `tempeh_onion_refused_total` | connections to `listen.onion` closed for want of a PROXY header naming a Tor circuit |
| `tempeh_nel_reports_total`, `tempeh_nel_reports_refused_total` | [network error reports](network-errors.md#network-errors-browsers-report) from browsers kept by this worker, and dropped |
| `tempeh_page_scripts_reports_total`, `tempeh_page_scripts_reports_refused_total`, `tempeh_page_scripts_flagged_total`, `tempeh_page_scripts_new` | [reports of what a page loaded](page-scripts.md#page-scripts) kept by this worker and dropped, origins it flagged new, and those new and not yet marked known |
| `tempeh_room_active`, `tempeh_room_capacity`, `tempeh_room_waiting`, `tempeh_room_store_failed_total` | per host and `room` (empty for the host's own, else a [room for some paths](waiting-room.md#rooms-for-some-paths)) with a [waiting room](waiting-room.md#waiting-room) open: visitors inside, how many it takes, tickets waiting; and the times its store did not answer |
| `tempeh_host_upstream_in_flight`, `tempeh_host_upstream_median_seconds`, `tempeh_host_upstream_failed_ratio` | per host: requests at its upstream now (per worker), the median time to the first byte and the share of answers it failed over the last 30s, as [`waiting_room.auto`](waiting-room.md#opening-by-itself) judges them |
| `tempeh_notifications_sent_total`, `tempeh_notifications_failed_total`, `tempeh_notifications_dropped_total` | with `notify`: messages delivered to Apprise, not accepted, dropped with the queue full |
| `tempeh_tracked_clients`, `tempeh_tracked_swarms`, `tempeh_bans_active`, `tempeh_tarpit_in_flight`, `tempeh_kernel_blocklist_entries`, `tempeh_rules_loaded{source,mode}` | gauges |
| `tempeh_score_threshold_block`, `tempeh_score_threshold_tarpit`, `tempeh_score_threshold_challenge` | gauges: the score thresholds in effect for every host (challenge 0: never by score); hosts of their own (`thresholds.hosts`) are in `GET /v1/thresholds` |
| `tempeh_tls_certificate_expiry_seconds` | `name`, `path`: when each certificate served expires (Unix time) |
| `tempeh_labyrinth_pages_total` | pages of the [labyrinth](ai-bots-and-agents.md#labyrinth) served: sent in by a rule, or a link of its pages followed |
| `tempeh_upstream_up` | `upstream`, `route` (the host and route name, empty for the main upstream and a backend), `backend`: 1 while the address answers, 0 while it is left out after a failure |
| `tempeh_upstream_in_flight` | the same labels: requests at the address whose responses are not done, on this worker |
| `tempeh_upstream_connections_total` | the same labels and `reused` (`true`, `false`): connections the requests to the address took on this worker, kept open from one before or opened for them |
| `tempeh_upstream_held` | the same labels and `state` (`drain`, `maintenance`): 1 while the address is held ([Draining and maintenance](routes-and-backends.md#draining-and-maintenance)) |
| `tempeh_cluster_redis_up`, `tempeh_cluster_events_queued`, `tempeh_cluster_events_dropped_total` | with `cluster.redis`: the connection, and decisions waiting for or lost on the way to the shared stream |
| `tempeh_log_records_total`, `tempeh_log_spool_records`, `tempeh_log_spool_bytes`, `tempeh_log_output_up` | `output`, `type`: [log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki) records by `result` (sent, failed, dropped), what a spool holds, whether the last delivery worked |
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

### Stats as JSON

`GET /v1/stats?window=1h&step=5m&top=10` returns per-minute aggregates for
the last `stats.retention` (24 h):

- totals, a time series by action, categories and status classes;
- every top-N table, the TLS ones among them (`tls_versions` as JA4 writes
  them, `t13`; `alpn`; `ciphers`, each hello counting every cipher suite it
  offers; `ja4_b` and `ja4_c`, the hashes; `tls_groups`, the key exchanges
  agreed), with `logins` and `login_failures` whole: every login
  endpoint, not only the top N;
- what answered and who asked: `status_codes`, `protocols`, `content_types`,
  `cache_statuses`, `cached_paths`, `cached_content_types`, `path_bytes`,
  `browsers`, `os`, `devices`, `user_agents` and `blocked_countries` (see
  [What answered, who asked](#what-answered-who-asked));
- `upstream`, for the window and in each point of the series: what the
  upstream took to answer and what it failed (see [The
  upstream](#the-upstream)), with `upstream_status_codes` among the tables;
- `page_views`, `visits` and `bot_page_views`, in the totals and each point,
  with the tables `pages` and `referrers` (see [Page views and
  visits](#page-views-and-visits));
- `endpoints`: the busiest endpoints the upstream or the cache answered,
  as many as `top`, with their times and shares (see
  [Endpoints](#endpoints));
- `previous`, with `compare=1`: the window before, as long, with its
  `totals`, `statuses` and `upstream`, and `partial` when counting began
  within it; none for `window=all` or a window longer than
  `stats.retention`;
- `statuses` in each point: the answers of the step by class;
- `countries`: the requests of every country seen, counted exactly, not only
  the top ones (at most 300 codes; empty for one host with `window=all`);
- without `host=`, the hosts with stats of their own (`hosts`) and their
  requests in the window (`host_requests`).

#### What answered, who asked

`status_codes` counts the codes as sent (`200`, `403`), where the series
has their classes. `protocols` names the client's HTTP version
(`HTTP/1.1`, `HTTP/2`, `HTTP/3`): behind a proxy, the proxy's to tempeh.
`content_types` names the answers by kind (`html`, `json`, `js`, `png`,
`empty` without a type), from the media type an event keeps in
`content_type`; `cached_content_types` and `cached_paths` are those the
[cache](caching.md) answered, `cache_statuses` what it did on the hosts
it keeps. `path_bytes` counts bytes, not requests: the paths that sent
the most.

`browsers`, `os` and `devices` read the User-Agent: `Firefox`, `Windows`,
`desktop`. A client that is no browser is named by the product it names
first (`curl`, `Uptime-Kuma`), a crawler in a browser's clothes by what
follows `compatible;` (`Googlebot`), and its device is `other`; `none`
counts requests without a User-Agent. It is what the client claims, not
proof: [Bot management](bot-management.md) says what it is.
`user_agents` has the User-Agents whole, cut at 200 characters.

#### The upstream

`upstream` counts the requests tempeh sent upstream: `answers`, and
`failed` with `failed_by`, why there was no answer (`connect`: it could
not be reached; `timeout`; `tls`: the handshake failed; `closed`: it
closed or reset the connection; `no_server`: every address in
maintenance; `other`). An answer the cache gave without the upstream is
neither.

`p50_ms`, `p95_ms` and `p99_ms` are the times to the first byte of the
answers, under which half, 95 and 99 in 100 came. A time leaves out
what tempeh waited for the client to send its request body, as best it
can be told: for a body held back while the upstream worked, it is
lower than the upstream's. They come from a
histogram every worker keeps per minute and day, its steps a fifth
apart, so a percentile is within a tenth of the true one, for any window
and over every worker. `mean_ms` is the mean; `connect_ms` and `tls_ms`
what a connection opened for an answer took (its name looked up and
connected) and its TLS handshake, of the `opened` answers that had one;
`wait_ms` the wait for an answer beyond its share of those.
`status_4xx` and `status_5xx` count its answers of those classes, per
minute and day like the times, by the status it sent: a response tempeh
withheld (`limits.session_cookies`, `websocket-not-switched`) is its own
502 to the client, not the upstream's. Minutes and days kept before tempeh
counted them have no classes and read as none. `upstream_status_codes` has the codes the upstream
sent, where `status_codes` has tempeh's own answers too.

A decision keeps it in `upstream` (`ms`, `status`, `opened`, `connect_ms`,
`tls_ms`, `error`); the search finds `upstream_ms:>500` and
`upstream_error:timeout`.

#### Page views and visits

A page view is a `GET` let through and answered with HTML (`2xx`,
`text/html`), or a page the browser asked again and got `304 Not
Modified`, loaded as a page: not in a frame, not fetched by a
script (`Sec-Fetch-Dest` other than `document`), not a prefetch
(`Sec-Purpose`). A visit is a page view from outside the site: without
a `Referer`, or with one of another host. A browser that sends no
`Referer` within its own site still says it came from there
(`Sec-Fetch-Site: same-origin`), and that view is no visit.

`page_views` and `visits` count those of people: a browser, or one an
AI drives for a user. Bots and other clients come without a `Referer`
every time, so each of their views would be a visit; `bot_page_views`
counts their views apart, and they have no visits. `pages` has the
pages people viewed, `referrers` the hosts their visits came from,
`(direct)` for those without a `Referer`. A host is all that is kept
of a `Referer`.

The category comes from [Bot management](bot-management.md), so a bot
that passes for a browser counts as a person until tempeh knows
better, and a client can write any host in its `Referer`: `referrers`
says what clients claim. A move to another subdomain, or back from a
sign-in at your identity provider, is a visit from that host.

The numbers count what came through tempeh: a page the browser took
from its own cache without asking is not in them. With
[auth requests](auth-requests-nginx-traefik-caddy.md) tempeh never sees the answer, so there
are no page views.

#### Endpoints

An endpoint is a method, a host and a route: the path with the
segments that name one thing among many (numbers, hashes, UUIDs,
tokens) as `:id`, so `/api/items/:id` stands for every item. The route
is the one [anomalies](anomalies.md) and [costs](costs.md) use. Only what the
upstream answered, failed or the cache answered counts: a request tempeh
blocked or challenged is none, or a scanner's guesses would push the
site's own endpoints out. For the same reason a `404` or `405` from the
upstream counts only for an endpoint already in the table. The classes
are those of the status the upstream sent. A method other than the common seven is
`OTHER`.

Each row has `method`, `host` and `route`; `requests`; `status_4xx`,
`status_5xx`, `cached` and `failed` (no answer from the upstream);
`answers`, the upstream's answers timed, with `p50_ms` and `p95_ms` from
the same histogram as `upstream`; and `series`, the requests of each
step of the report's series.

A minute and a day keep their busiest endpoints, `stats.top_k` a
minute and four times that while a day is open, the way the top tables
do. `requests` is approximate in the same way: an endpoint that took a
place in a full table carries the count of the one it replaced.
`counted` are the requests counted with their classes, so a share is
`status_5xx / counted`. With `host=` and `window=all`, the days give
the host's own endpoints from the table of all hosts.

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
[log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki), or point a collector
(Alloy, Vector, Filebeat) at the file.

## Tokens with a role

The admin token can do everything, so it belongs to `tempeh ctl` alone.
Everything else gets a token of its own, with the role it needs (the
[roles](signing-in-and-roles.md#signing-in-and-roles) of the dashboard):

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

## Admin API reference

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
| `GET /v1/status` | viewer | counters, loaded rules, the workers, how they share their state, the upstream addresses, the TLS of tempeh's own connections, where the data is kept ([below](#what-the-status-says)) |
| `GET /v1/stats?window=&step=&top=&host=` | viewer | aggregates and top-N tables; `host=` for one host's own (404 when it has none), `hosts` lists the hosts that have them |
| `GET /v1/rules?source=` | viewer | rules with hit counters, and for a rule in shadow what it would have done enforced this week (`if_enforced`, [When a rule in shadow is ready](running-it-for-real.md#when-a-rule-in-shadow-is-ready)); its `exceptions` and the matches they took (`excepted`) |
| `GET /v1/rules/{id}/source` | viewer | a loaded rule as its file has it, comments kept: a Sigma rule's file, a policy's entry; 404 for a built-in rule |
| `GET /v1/rules/{id}/contribution` | viewer | a rule of your own as a file for the [community](subscribing-to-rules.md#giving-one-of-yours): `file`, `yaml` and the `url` that opens it at GitHub, none when it names something of this tempeh (`own`) or would not be taken (`why`) |
| `PATCH /v1/rules/{id}` `{"mode":"enforce"}` | operator | change a rule's mode (persisted): `rule_modes` in tempeh.yaml where it is [written](changing-things-from-the-dashboard.md#written-into-tempehyaml), else the data directory; `""` goes back to the rule's own |
| `POST /v1/rules/{id}/exceptions` `{"when":"…","note":"…"}` | operator | give a rule an [exception](policies-cel.md#exceptions): `rule_exceptions` in tempeh.yaml where it is written, else the data directory; `DELETE` with the same `when` takes it out |
| `POST /v1/rules/{id}/exceptions/test` `{"when":"…"}` | viewer | what the exception would take of the decisions in memory where the rule matched; changes nothing |
| `GET/POST /v1/policies`, `DELETE /v1/policies/{id}` | viewer / admin | the CEL rules added at runtime, with their source and why one does not load. `POST` takes one rule's YAML, `?mode=` `shadow` (default), `enforce`, `off`, `rule`, or `keep` (the mode of the rule it replaces; shadow if new). The same id replaces the rule |
| `GET /v1/rule-sources` | viewer | the [sources of subscribed rules](subscribing-to-rules.md#subscribing-to-rules): their release, the last look, the changes that wait, and what was not taken |
| `POST /v1/rule-sources` `{"preset":"tempeh"}` or `{"name":"…","url":"…","key":"…"}` or `{"join":"…"}`, `PUT`/`DELETE /v1/rule-sources/{name}` | admin | subscribe, change `packs` and `trust` (or the token, with a new `join`), or end it; written into tempeh.yaml |
| `POST /v1/rule-sources/{name}/sync` | admin | look at the source now |
| `POST /v1/rule-sources/{name}/changes/{id}` `{"hash":"…","take":true}` | admin | take the change of an enforced rule, or keep the rule (`false`); `hash` is the change's as listed, so one that changed since is refused |
| `GET /v1/rule-hub` | viewer | the [rules shared with your other tempehs](subscribing-to-rules.md#sharing-rules-between-your-own-tempehs): what is published, the packs there are, the nodes with when each last asked, and the rules they sent that wait (`waiting`) |
| `PUT /v1/rule-hub` `{"host":"…","packs":[],"inbox":true}`, `DELETE /v1/rule-hub` | admin | share them, and take rules from the nodes, or stop; written into tempeh.yaml |
| `POST /v1/rule-hub/inbox/{id}` `{"hash":"…","take":true,"mode":"keep"}` | admin | take a [rule a node sent](subscribing-to-rules.md#rules-from-the-nodes), or reject it (`false`, with a `note` for the node); `hash` is the rule's as listed, so another version is refused |
| `GET /v1/rule-sources/{name}/send/{rule}` | viewer | what would be sent to a hub: the rule's text, its `hash`, and what of this tempeh it names (`own`) |
| `POST /v1/rule-sources/{name}/send/{rule}` `{"hash":"…","note":"…"}` | admin | send it |
| `POST /v1/rule-hub/nodes` `{"name":"…"}`, `DELETE /v1/rule-hub/nodes/{id}` | admin | make a node and its connection code (`code`, in this answer only), or take it back |
| `POST /v1/reload` | admin | reload rules from disk; `restart` names what changed that only a restart takes up, `warnings` rules too costly for ordinary large requests |
| `GET /v1/thresholds` | viewer | the score thresholds for every host, and the hosts with their own (`thresholds.hosts`), the closest first: what decides them and which of the three each entry sets |
| `POST /v1/thresholds/preview` | viewer | what the rules would decide over the last 24 hours' decisions in memory with other thresholds (`challenge`, `tarpit`, `block`, and `host` for one host's own): how many would end differently, from what to what, with some request ids ([The score thresholds](changing-things-from-the-dashboard.md#the-score-thresholds)) |
| `PUT /v1/thresholds` | admin | sets the score thresholds (`challenge`, `tarpit`, `block`) in tempeh.yaml and reloads; with `host` (a name or `*.domain`), that host's own in `thresholds.hosts` |
| `DELETE /v1/thresholds/hosts/{host}` | admin | takes a host's own thresholds out: it is decided by every host's again |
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
| `POST /v1/events/{id}/share` | operator | a link that shows the decision to someone without the dashboard ([Sharing a decision](sharing-a-decision.md#sharing-a-decision)) |
| `POST /v1/shares` | operator | one link to several decisions |
| `GET /v1/shares`, `DELETE /v1/shares/{id}` | viewer / operator | the shared links that still work, without their tokens; withdraw one |
| `GET /v1/clients/{ip}` | viewer | a client's behaviour counters |
| `POST /v1/clients/{ip}/forgive`, `POST /v1/clients/{ip}/allow` | operator | forgive a client, or let it past every rule ([A misjudged client](changing-things-from-the-dashboard.md#a-misjudged-client)) |
| `GET/POST /v1/bypass`, `DELETE /v1/bypass/{host}` | viewer / operator | the bypasses and *challenge everyone* and the waiting rooms in effect ([Bypass and under attack](changing-things-from-the-dashboard.md#bypass-and-under-attack)) |
| `DELETE /v1/proxy_proof/{proxy}/seen` | admin | forget that a worker saw a CDN's proof: its word is taken without it again until one sees it ([Prove it is your account](behind-a-cdn.md#prove-it-is-your-account)) |
| `GET /v1/swarms?host=&top=` | viewer | the swarms of the last minute with the most clients, as this worker counts them; `ban` names the ban that blocks one |
| `GET /v1/costs?host=&top=` | viewer | the most expensive routes this worker learned |
| `GET /v1/logins` | viewer | each [login endpoint](logins.md#logins) with its window and the attempts, failures and accounts (up to 256) in it |
| `GET /v1/openapi` | viewer | the APIs of `openapi.apis`: where each document was found, its title, version and operations, when it was loaded, the last error, and how many endpoints were learned and how many of them the document lacks ([APIs (OpenAPI)](apis-openapi.md#apis-openapi)) |
| `GET /v1/openapi/endpoints?api=` | viewer | the endpoints the workers learned for an API from its traffic ([What clients use](apis-openapi.md#what-clients-use-discovery)) |
| `GET /v1/openapi/draft?api=` | viewer | what was learned, as an OpenAPI 3.1 document to download |
| `GET /v1/openapi/apis` | viewer | `openapi.apis` as tempeh.yaml holds it, with its `version`, and whether tempeh writes the file |
| `POST /v1/openapi/apis`, `PUT/DELETE /v1/openapi/apis/{name}` | admin | add an API, change one where it stands, take one out: `{"api": {...}, "version": "..."}`, `DELETE` with `?version=`; the document from the upstream only ([APIs on the dashboard](apis-openapi.md#apis-on-the-dashboard)) |
| `GET /v1/bots`, `PUT/DELETE /v1/bots/{category}` | viewer / admin | what happens to the bots of each category (`added` only where a person set it, not for `bots` in tempeh.yaml), and the bots tempeh knows |
| `GET/POST /v1/routes`, `DELETE /v1/routes/{host}` | viewer / admin | where hosts go |
| `GET/POST /v1/servers` | viewer / operator | the upstream addresses drained or in maintenance ([Draining and maintenance](routes-and-backends.md#draining-and-maintenance)) |
| `GET /v1/cache`, `POST /v1/cache/purge` | viewer / operator | the hosts the [cache](caching.md#caching) keeps, what this worker holds, the purges of the last hour; a purge `{"host": "www.example.com", "path": "/assets/"}` (`*` every host, `*.domain`) for every worker |
| `GET/POST /v1/hosts`, `DELETE /v1/hosts/{name}` | viewer / admin | the names served |
| `GET/POST /v1/bans`, `DELETE /v1/bans/{id}` | viewer / operator | bans |
| `GET /v1/edge-push` | viewer | the bans for the [CDN's list](blocking-at-the-cdn.md#blocking-at-the-cdn) (`entries`, `on_list`: whether it is there), those held back with why (`held_bans`), the last look at the list (`look`), how adding and taking off goes (`adds`, `removals`), lists still to be emptied (`old`), and the CDNs [without a proof](blocking-at-the-cdn.md#bans-without-a-proof) (`unproven`) |
| `POST /v1/edge-push/sync` | operator | read the CDN's list now; what is wrong with it is in `look.error`. Within a minute of the last look, or while the CDN has put tempeh off, the answer is that look. The worker that keeps the list then changes what is due. 409 while `edge_push` is off |
| `GET /v1/anomalies`, `GET /v1/anomalies/{id}` | viewer | [anomalies](anomalies.md#anomalies), how far each host's normal got, the rules made from each, an open one's last hour; one with its minutes and evidence |
| `GET /v1/attacks`, `GET /v1/attacks/{id}` | viewer | [attacks](attacks.md#attacks) under way and ended this week, in the order they matter (`host`, `kind`, `all=1`, `limit`); one with every list and the same actor's other attacks on the host |
| `GET /v1/rooms` | viewer | the [waiting rooms](waiting-room.md#watching-it) visited while open (each with its `host` and, for a [room for some paths](waiting-room.md#rooms-for-some-paths), its `room`; inside, capacity, waiting, let in a minute, the event that holds one open) and how each host's upstream copes, as `waiting_room.auto` judges it; the events set (`events`, each with `opens` and `state`: `to_come`, `prequeue`, `on`, `over`); the rooms for some paths as listed (`paths`, each with the `events` that name it) and `except` |
| `PUT /v1/rooms/settings`, `DELETE /v1/rooms/settings/hosts/{host}` | admin | how many visitors a room takes, lets in a minute and how (`queue`: `fifo`, `random`, `reject`; for a host also `inherit`) and whether apps asking JSON wait (`json`), written into tempeh.yaml: `{"active": 300, "new_per_minute": 60, "queue": "random", "idle": "5m"}` for every host, `{"host": "shop.example.com", "active": 50}` for one (`"new_per_minute": -1`: no bound for it); a number left out stays ([Waiting room](waiting-room.md#waiting-room)) |
| `PUT /v1/rooms/events/{name}`, `DELETE /v1/rooms/events/{name}` | admin | a waiting room set for a time, or the one of that name changed, written into tempeh.yaml: `{"host": "shop.example.com", "start": "2026-12-24T18:00:00+01:00", "end": "2026-12-24T22:00:00+01:00", "prequeue": "30m", "shuffle": true}`, with `active`, `new_per_minute`, `queue` of its own if wanted, and `room` to hold one of `waiting_room.rooms` instead of the host's; `409` when it would hold a room at the same time as another ([Set for a time](waiting-room.md#set-for-a-time)) |
| `PUT /v1/rooms/paths/{name}`, `DELETE /v1/rooms/paths/{name}` | admin | a [room for some paths](waiting-room.md#rooms-for-some-paths), or the one of that name changed where it stands, written into tempeh.yaml: `{"host": "shop.example.com", "paths": ["/checkout/**", "/cart"], "always": true}`, with `active`, `new_per_minute`, `queue`, `json` of its own if wanted; `409` when an event that names it would no longer fit, or (`DELETE`) while one names it |
| `PUT /v1/rooms/except` | admin | the paths that never wait, the whole list: `{"paths": ["/assets/**", "/api/health"]}` |
| `GET /v1/network` | viewer | what [`network`](network.md#network) says for every host and the hosts with their own (`hosts`, a key left out `null`: every host's), with how tempeh listens (`listen`, `dual_stack`, `http3`), `max_size`, `nel`, `onion` and where the client's country comes from (`country_from`: `header`, `database`, `both` or empty) |
| `PUT /v1/network`, `DELETE /v1/network/hosts/{host}` | admin | sets `grpc`, `true_client_ip` (`on`, `off`), `country_header` (a name, `""` for none), `pseudo_ipv4` (`off`, `add`, `overwrite`) and `method_override` (`drop`, `keep`) in tempeh.yaml and reloads: `{"grpc": "on", "country_header": "CF-IPCountry"}` for every host; with `host` (a name or `*.domain`) that host's own in `network.hosts`, where `inherit` takes every host's; a key left out stays |
| `GET /v1/robots` | viewer | the robots.txt tempeh answers itself ([`robots.hosts`](ai-bots-and-agents.md#your-own-robotstxt-lines)): each entry's `host`, `mode` (`add`, `replace`) and `text`, whether the bots are held to it (`enabled`), and the hosts served (`served`) |
| `GET /v1/robots/{host}` | viewer | a host's robots.txt read from the upstream now (`upstream`: `status`, `body`, `error`) and what tempeh answers in its place (`served`: `status`, `body`, `cut`; `null` without an entry) |
| `POST /v1/robots/preview` | viewer | the same for a draft, nothing written: `{"host": "shop.example.com", "mode": "add", "text": "User-agent: GPTBot\nDisallow: /\n"}`; `mode` `off` shows the upstream's file as it goes out without one |
| `PUT /v1/robots`, `DELETE /v1/robots/hosts/{host}` | admin | sets a host's entry (a name or `*.domain`) in tempeh.yaml and reloads, with the same body; the lines are checked as they load |
| `GET /v1/nel` | viewer | whether tempeh asks browsers for [network error reports](network-errors.md#network-errors-browsers-report), and what those of the last 24 hours say: counts by host and kind, the latest |
| `GET /v1/pagescripts` | viewer | what the sites' pages load as browsers report it ([Page scripts](page-scripts.md#page-scripts)): the settings and each host's inventory, new origins first |
| `POST /v1/pagescripts/known` | operator | marks an origin a host's pages load as the site's (`host`, `kind`: `script` or `connect`, `origin`): no longer new |
| `POST /v1/pagescripts/forget` | operator | forgets an origin (`host`, `kind`, `origin`), or with `host` alone every origin of the host no one marked known, on every worker; answers `{"forgotten": n}` |
| `GET /v1/patterns?window=1h` | viewer | [rules suggested](anomalies.md#patterns-rules-from-an-attack) from what the suspicious requests had in common and good ones did not, each with its rule if added already |
| `GET /v1/tls/names` | viewer | the names of the cipher suites, extensions and signature algorithms tempeh knows, by 4-digit hex code, and which cipher suites are weak ([The TLS hello](client-signals.md#the-tls-hello)) |
| `GET /v1/blocklist?since=&wait=30s` | viewer | kernel blocklist (long poll), used by `tempeh enforce` |
| `DELETE /v1/blocklist?prefix=` | operator | unblock an escalated client: reset its reputation and lift the bans tempeh made for it |
| `GET/POST /v1/tokens`, `DELETE /v1/tokens/{id}` | admin | the [tokens made with a role](#tokens-with-a-role), never their hashes |
| `GET /v1/mcp/grants`, `DELETE /v1/mcp/grants/{id}` | admin | the [MCP grants](mcp-access-to-tempeh.md#grants) people gave clients, never their tokens; with `dashboard.mcp` |
| `GET /v1/mcp/proposals`, `POST /v1/mcp/proposals/{id}/reject` | admin | what [MCP clients proposed](mcp-access-to-tempeh.md#proposals); confirmed only on the dashboard |
| `GET /v1/mcp/endpoints` | viewer | the [MCP endpoints](mcp-servers.md#mcp-servers-on-the-dashboard) in effect, those tempeh.yaml holds with their `version`, and tempeh's own MCP server |
| `POST /v1/mcp/endpoints`, `PUT/DELETE /v1/mcp/endpoints/{name}` | admin | add one (in shadow), change one where it stands, take one out: `{"endpoint": {...}, "version": "..."}`, `DELETE` with `?version=`; 409 when the list changed since, or tempeh.yaml is not written |
| `POST /v1/mcp/allow` | admin | allow what an endpoint refused: `{"endpoint", "kind", "value", "version"}`, `kind` `tool`, `method`, `origin` or `client` (an address or its pseudonym); names only as they are, never a pattern ([Allowing what an endpoint refused](mcp-servers.md#allowing-what-an-endpoint-refused)) |
| `GET /v1/audit?…` | admin | the [audit log](#audit-log), newest first ([below](#older-decisions-and-the-audit-log)) |
| `GET /v1/agent-search`, `POST /v1/agent-search/{host}/crawl` | viewer, admin | the [search for agents](search-for-agents.md#admin-api): each host's index and its last crawl; crawl one again now |
| `GET/POST /v1/backups`, `GET/DELETE /v1/backups/{id}` | admin | the [snapshots of the setup](backup-and-restore.md#backup-and-restore): list, make one (`{"name"}`), one against the setup now, remove one |
| `POST /v1/backups/{id}/restore` | admin | put sections back: `{"sections": [...], "expect": {"<section>": "<version>"}, "at", "passphrase"}`; 409 when one changed since, 422 when the result would not load |
| `GET/POST /v1/backups/{id}/export`, `POST /v1/backups/import` | admin | a snapshot as an archive, with `POST {"passphrase"}` the secrets and API tokens sealed in it; an archive taken in as a snapshot ([Export and import](backup-and-restore.md#export-and-import)) |

### What the status says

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
- `tls_links`: the TLS connections the worker opened itself, by `kind`
  and `target`, with the latest handshake's `version`, `group` and `pq`,
  when it was (`at`) and how many there were (`handshakes`); see
  [Post-quantum TLS](post-quantum.md#tempehs-own-connections);
- `storage`: where the data is kept (files, Redis or memory, with the paths
  and keys);
- `lookups`: each lookup turned on, whether it looks up
  (and why not), today's count and limit, and for a lookup the names the
  search takes of its answers;
- `proxy_lists`: for each CDN whose proof is required, its ranges `built_in`
  and `fetched`, when the last good list came (`updated`), and why the last
  download was not taken (`failed`); see
  [Behind a CDN](behind-a-cdn.md#lists-at-run-time);
- `edge_push`, while it is on or a list still holds entries of tempeh's: how
  many bans the CDN's list is to hold (`total`), how many are held back by
  reason (`held`), the CDNs whose missing proof holds some back
  (`unproven`), the last look at the list, and how changing it goes; see
  [Blocking at the CDN](blocking-at-the-cdn.md#blocking-at-the-cdn).

### Decision filters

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
| `backend=` | the route that took the request, as `req.backend` names it (`-` for the main upstream and unnamed routes; see [Routes and backends](routes-and-backends.md#routes-and-backends)) |
| `q=` | a query in Lucene's syntax, as Graylog takes it ([Searching decisions](built-in-dashboard.md#searching-decisions)); one that does not parse is a 400 saying why |
| `time=` | a time as `timestamp:` takes it: `>=now-1h`, `2026-11-30`, `[2026-11-30T10:00 TO 2026-11-30T12:00]` ([Times](built-in-dashboard.md#times)) |
| `tz=` | the zone of the dates in `time=` and `q=` without an offset, as the zone database spells it (`Europe/Vienna`); UTC without it |
| `limit=`, `before=` | the page size (50, up to 1000); `before=<request id>` returns the next page |

`X-Total-Count` and `X-Offset` give the matches in memory and the page's
position.

### Older decisions and the audit log

**`GET /v1/events/history`** reads decisions older than those in memory
back from the log system
([events.history](log-shipping-syslog-gelf-loki.md#older-decisions-from-the-log-system)). It answers
`{source, events, cursor}` (source: graylog, loki, opensearch or
elasticsearch), newest first; `cursor=` goes on to older ones. A time in
`time=` or `q=` is the search's time range in the log system. 404 without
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

### What the changes take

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
empty for a bypass, `attack` to challenge everyone, or `wait` to open the
[waiting room](waiting-room.md#waiting-room). `DELETE` ends it, 404
when the host has none.

**Bots.** `PUT /v1/bots/{category}` takes `{"action": "verified"}`
(`allow`, `verified`, `challenge` or `block`); `DELETE` leaves the category
to the rules. Rules come from `bots.categories` in tempeh.yaml
(`by: tempeh.yaml`), [written there](changing-things-from-the-dashboard.md#written-into-tempehyaml) where tempeh
may, and the data directory.

**Routes.** `GET` lists the routes from tempeh.yaml (a host with a list has
one entry per route, in order, with its `name`, `path`, `strip_prefix`,
`methods`, `when`, `timeouts` and `backend`), the `backends` they name,
those kept in the data directory, and the main upstream. `POST` takes
`{"host": "app.example.com", "upstream": "https://app.provider.example", "send_host": "upstream", "tls_verify": "full"}`.
With tempeh.yaml [written](changing-things-from-the-dashboard.md#written-into-tempehyaml), it sets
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
With tempeh.yaml [written](changing-things-from-the-dashboard.md#written-into-tempehyaml), `POST` and `DELETE`
change `hosts` there; otherwise its names are fixed (409).

**Bans.** `POST /v1/bans` takes
`{"kind": "swarm", "value": "…", "ttl": "1h", "reason": "…"}` with kind
`ip`, `cidr`, `ja4` or `swarm`; a swarm value is the id, optionally with
`@host`. At most 50,000 bans are in effect (409 past that). An `ip` or
`cidr` ban keeps its `country`: from the GeoIP database, or else from the
address's latest decision in memory (a country header such as
CF-IPCountry names it only on requests). `GET /v1/bans` lists it, and the
dashboard shows its flag. A `reason` that starts as tempeh's own or an MCP
client's do (`repeat offender:`, `agent canary:`, `MCP:`) is refused.

**Tokens.** `POST /v1/tokens` takes
`{"name": "grafana", "role": "viewer", "ttl": "90d"}` (`ttl` empty: until
taken back) and answers 201 with the `token`, shown only then.

---

