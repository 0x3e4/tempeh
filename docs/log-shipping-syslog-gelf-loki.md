# Log shipping (syslog, GELF, Loki)

tempeh can send what it does straight to your logging system, with no
collector in between. Each output picks the streams it wants:

| Stream | What | Typical use |
| --- | --- | --- |
| `events` | one record per request decision: client, request, action, score, matched rules, JA4 | SIEM correlation, dashboards, hunting |
| `audit` | who changed what, what was refused, sign-ins, what tempeh did by itself (see below) | who changed what, and when |
| `app` | tempeh's own log: startup, rule loading, reload failures, upstream errors | operations |

The `audit` stream holds:

- every change through the admin API or the dashboard: bans, unbans,
  bypasses, rule modes and exceptions, rules, Sigma uploads and syncs with the rules they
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
[Audit log](reporting-and-grafana.md#audit-log)).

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
[`deploy/tempeh.yaml`](../deploy/tempeh.yaml). Outputs are read at startup: a
reload that finds `logging` changed says so (`tempeh ctl reload`, the
dashboard and the log) and leaves the running outputs as they are.

## Output types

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

## Output options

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
| `blocked` | blocked, tarpitted or sent into the [labyrinth](ai-bots-and-agents.md#labyrinth) |
| `all` | every request |

`logging.level` (`info`) and `logging.format` (`json`, or `text`) are for
tempeh's own log on stderr.

## What a decision record holds

An event record, as a JSON line:

```json
{"time":"2026-10-25T20:08:00.447Z","stream":"events","level":"warning",
 "msg":"block GET example.com/.env 403 score=90 rules=sensitive-files",
 "request_id":"e550382be8b62c88","client_ip":"198.51.100.7","method":"GET","scheme":"https",
 "http_host":"example.com","path":"/.env","proto":"HTTP/2.0","status":403,"action":"block",
 "score":90,"reason":"sensitive-files","rules":["sensitive-files"],"category":"tool",
 "ua_family":"curl","user_agent":"curl/8.5","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1",
 "tls_version":"13","country":"AT","asn":64500,"reputation":25,"rate_1m":3,"duration_ms":0.22}
```

Besides these, where they apply:

| Fields | When |
|---|---|
| `query` | the request had a query (redacted) |
| `bot`, `bot_verified`, `bot_verifiable` | a client that claims to be a bot |
| `backend` | the route that took it |
| `proxy` | it came through a trusted proxy: `cloudflare`, or `trusted` for another |
| `api`, `api_operation`, `api_unknown` | an API |
| `mcp_endpoint` | an MCP endpoint |
| `login`, `login_failed` | a login attempt: its endpoint, and whether it failed (the account is in the whole decision only) |
| `session` | the [session](logins.md#sessions-after-the-login) a good login started that the request carried, by its pseudonym |
| `markdown` | an agent asked the page as [Markdown](markdown-for-agents.md#seeing-it): `converted`, `native`, `not_html`, `too_large`, `unread` or `busy` |
| `cache`, `cache_reason` | what the [cache](caching.md#seeing-it) did for it (`hit`, `miss`, `stale` and the like), and why it kept nothing or let it past |
| `content_type` | the media type of the answer the client got, without parameters (`text/html`) |
| `upstream_ms`, `upstream_error` | what the upstream took to the first byte of its answer, in ms, or why it gave none (`connect`, `timeout`, `tls`, `closed`, `no_server`, `other`) |
| `ban` | a ban applied |
| `shadow_action`, `shadow_score` | a shadow rule would have decided otherwise |
| `trusted`, `overruled` | an `allow` rule decided, and the rules it [overruled](how-a-decision-is-made.md#how-a-decision-is-made) (not in `rules`) |
| `sni` | the server name of the TLS handshake |
| `alpn`, `ja4_r` | the first protocol the hello offered, and the hello unhashed (where tempeh ended TLS; see [The TLS hello](client-signals.md#the-tls-hello)) |
| `tls_group`, `tls_pq`, `tls_pq_offered` | the key exchange agreed, whether it was post-quantum, and whether the hello offered one (where tempeh ended TLS; see [Post-quantum TLS](post-quantum.md#seeing-it)) |
| `node` | the worker |
| `headers` | with `include_headers: true` |
| `lookup_<service>`, `lookup_<service>_<field>` | a client a service's [lookup](sigma-rules.md#lookups) asked about (below) |

A lookup's fields appear only for a client that service asked about,
so a tempeh without lookups ships no such fields. `lookup_abuseipdb` is `found` or `not_found`, and only a found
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

## Delivery and safety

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

## Spooling to disk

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

## When nothing arrives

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

## Older decisions from the log system

The dashboard, `/v1/events` and `ctl events` show the decisions in memory:
the last `events.ring` (10 000) per worker, on a busy site minutes to
hours. tempeh keeps no more than that, in memory or anywhere, however
large the site.

With `events.history` it reads older ones back from the log system an
output sends them to, when someone pages past the ring. A search for a
time (`timestamp:` or the dashboard's time menu, see
[Times](built-in-dashboard.md#times)) asks the log system for that time
only. tempeh is no part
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

### The history settings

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

### History examples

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

### Where older decisions show

Once the decisions in memory end, the dashboard offers *older, from Loki*
(or Graylog, OpenSearch, Elasticsearch), page by page, with the filters
set. `tempeh ctl events -older` does the same (`-cursor` goes on), and so
do `GET /v1/events/history` and the MCP tool
[`tempeh_search_history`](mcp-access-to-tempeh.md#what-a-client-may-do). A decision read back says where from in its
trace, and links to it in Graylog.

**What comes back.** By default, the fields the output sends: time,
request, client, action, score, reason, matched rules, status, JA4, user
agent, category, bot, country, network, route, API and MCP endpoint, and
what the [lookups](sigma-rules.md#lookups) said where they were asked. A
lookup's answer comes back as its definition says: its fields only, in
their types and limits, whatever the record holds. The trace shows those and names the
rules.

With `include_event: true` on a `gelf`, `json` or `loki` output, the whole
decision goes along as `full_message` (GELF's, and a field of that name in
a JSON line), and an older decision comes back with its full trace. That
costs a few KB more per decision in the log system. A JSON line shortened
for UDP leaves it out.

**Filters.** The log system itself matches these, as plain values and
ranges, from the filters and from what a [query](built-in-dashboard.md#searching-decisions)
requires: the action, the client address, the status, the score, the
country, the network (ASN), the shadow action and whether a bot was
verified. A lookup's marker, bools, whole numbers and texts of a fixed set
of words go along too. tempeh then runs the whole filter of
`/v1/events` on what comes back, so every filter is exact.

> [!NOTE]
> The log system has only what the output sent. `events: notable` (the
> default) leaves out plain allows, and a filter that needs what the fields
> leave out (an MCP call, `verified=no`) matches only decisions shipped
> with `include_event`.

### Graylog's side

tempeh asks for its own messages (`app:tempeh AND stream:events`), newest
first, below the oldest decision in memory. Make an access token for a
user whose role may search the stream with tempeh's events, and nothing
else. Values from a filter are quoted, so none changes the query.

Graylog's own container serves its API on plain HTTP, port 9000: on the
same Docker network that is `url: http://graylog:9000` (the container's
name), and `tls_verify` does not apply.

### Loki's side

tempeh picks its streams by the labels the `loki` output sets
(`app="tempeh"`, `stream="events"`, the action, and the output's static
labels in `labels`). It reads only the fields it compares from the line
(`| json status="status"`), and compares them there (`| status>=400`). A
field one of your static labels names too is left to tempeh's filter.

Loki refuses a range longer than `max_query_length` (721h by default), so
a search goes back 30 days at a time, as far as `max_age`. With several
tenants, `tenant` is the output's; the credentials need nothing but
queries.

### The index's side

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

### Paging, cost and privacy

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

### Credentials and certificates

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

