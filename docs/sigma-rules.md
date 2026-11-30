# Sigma rules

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

## How detection rules become inline rules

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

An override applies everywhere. Where a rule is wrong, such as on the
clones of your own git server that a keyword rule takes for source code
enumeration, an [exception](policies-cel.md#exceptions) takes its matches
there only, and the rule keeps watching everyone else.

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

## Fields and modifiers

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
| `body.type`, `body.field`, `body.field_count`, `body.files`, `body.depth` | the request body (see [Request bodies](request-bodies.md#request-bodies)) |
| `mcp.method`, `mcp.tool`, `mcp.resource` | an MCP request (see [MCP servers](mcp-servers.md#mcp-servers)) |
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

## Correlation rules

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
[networks](swarms.md#swarms) for wider rotation).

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

## Adding rules at runtime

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
[Built-in dashboard](built-in-dashboard.md#built-in-dashboard).

**2. Drop files into a rules directory.** With `watch_rules: 10s`, tempeh
polls the policy, Sigma and config files and reloads when one changes.
`tempeh ctl reload` and `SIGHUP` reload immediately.

## Address lists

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
| ThreatDefence | `agentic-attacks` (addresses of AI agent framework intrusions) | |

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
[write it](changing-things-from-the-dashboard.md#written-into-tempehyaml), as the preset, and the list is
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
[alerts'](alerts-apprise.md#alerts-apprise) are: never shown again, never in tempeh.yaml.
Its variable wins: `TEMPEH_`, the service's id in upper case with `-` as
`_`, and `_KEY` (`TEMPEH_ABUSECH_KEY`, `TEMPEH_GREYNOISE_KEY`). The API behind it is `GET /api/services` and
`PUT /api/services/{id}/key`.

**Links with a token of their own.** A link that signs itself in is a
secret: one with a user and password, a query such as `?token=`, or a path
segment after `token`, as GreyNoise's token links have. Such a link is
fetched as it is, with no key.

Added on the dashboard, it is kept as a secret (in the data directory, as
the [alerts'](alerts-apprise.md#alerts-apprise) are, shared through Redis). tempeh.yaml, the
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

## Integrations

A service tempeh asks about clients is a definition file, not code: who it
is, the key it takes and where that key may go, the lists it offers, and
what it answers about one address ([Lookups](#lookups)).
tempeh ships the services above; `integrations.dir` adds yours, or
replaces a built-in one by its id. A new list or service then needs no new
tempeh.

**Writing one yourself.** Anyone can write a definition and share it as a
file: put it in `integrations.dir` and reload. It can offer address lists
(a text, CSV or JSON file over https) and a lookup (one request per address,
answered in JSON), with a key that goes only to the hosts it names. Rules,
the dashboard, the logs and the search take its fields at once. What it
cannot do needs code: a service that answers in something other than
JSON, one that needs a sign-in in several steps (an OAuth exchange, signed
requests), or one that tempeh would send reports to.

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

## Lookups

tempeh can ask other services about the clients it finds suspicious. Each
is off until you turn it on:

| Service | Key | Rules read |
| --- | --- | --- |
| [GreyNoise](#greynoise) | none needed; a free one allows more | `classification`, `noise`, `riot`, `name` |
| [AbuseIPDB](https://www.abuseipdb.com) | free, required | `score`, `reports`, `usage`, `whitelisted` |
| [ipapi.is](https://ipapi.is) | free, required | `vpn`, `proxy`, `tor`, `datacenter`, `abuser` |
| [Shodan InternetDB](https://internetdb.shodan.io) | none | `tags`, `ports`, `vulns` |

```yaml
lookups:
  greynoise: {enabled: true}
  internetdb: {enabled: true}
  abuseipdb:
    enabled: true
    daily_limit: 100   # the default; AbuseIPDB's free plan allows 1000
    min_score: 30      # the default
    cache: 24h         # the definition's, unless set
```

**Never on a request's path.** A client is queued when tempeh blocked,
challenged or tarpitted it (or a shadow rule would have blocked it), or when
it scored `min_score`. A worker looks it up in the background, the most
suspicious first, and keeps the answer for `cache`. A full queue keeps the
most suspicious clients; one that waited an hour went quiet and is dropped.
The client's next request carries the answer.

**Only where the answer can matter.** No lookup goes to a client that is
banned, blocked outright by an enforced rule (not by its score), on one of
that service's own lists (your [GreyNoise Block](#greynoise) list already
says so), or a bot whose identity was confirmed. The dashboard counts them
as *spared*. Nor does one go to a host under a
[bypass](changing-things-from-the-dashboard.md#bypass-and-under-attack), to a trusted proxy's own address, or for
a challenge that only [under attack](changing-things-from-the-dashboard.md#bypass-and-under-attack) set; these
are not counted.

**Which addresses.** Public ones only: never a private, loopback,
carrier-grade NAT or link-local address, a Tor circuit or a pseudonym.
Otherwise clients' addresses do go to the service; that is what a lookup
is.

> [!NOTE]
> With `privacy.addresses: pseudonymize` every lookup stays off whatever
> `enabled` says, and the dashboard says why: the lookups would send
> clients' addresses to a third party.

**The limits.** Each service paces itself by what its answers say the key
has left and when that renews (`X-RateLimit-*`): tempeh spreads what is
left over the time until then, so a busy hour does not spend the week. With
none left, or after a 429, it stops until the renewal, and the dashboard
says until when. `daily_limit` is tempeh's own cap on top (midnight UTC to
midnight). With `cluster.redis` the answers, the counts and the pace are
shared, so the workers ask once between them.

The status page tells the two apart: *limit reached* is `daily_limit`,
*used up at* a service is its allowance, with the time it renews. The
count is the lookups asked today by all workers together. A lookup refused
at the limit does not count, and a worker that just started shows the
cluster's count.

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
`TEMPEH_ABUSEIPDB_KEY`, `TEMPEH_IPAPI_KEY` and `TEMPEH_GREYNOISE_KEY`. A service
that requires one stays off without it, and the dashboard says why.
ipapi.is gets its key in the POST body, never in the URL.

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
it at your own network.

The `page` link hands the client's address to whoever it names when
someone clicks it, so in a file of your own it stays on the lookup's host or
the site's. tempeh's own definitions are checked here and may link to the
service's web app elsewhere, as GreyNoise's does (`viz.greynoise.io`). A
file that replaces one of them by its id counts as your own.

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
[Written into tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml)). AbuseIPDB's page
also holds the [reports](#reports-to-abuseipdb) to it. The API is `GET /api/lookups`,
`PUT /api/lookups/{id}` and `POST /api/lookups/{id}/check`. A reload takes
`lookups` up.

**In your logs and the search.** A decision on a client a service asked
about ships `lookup_<service>`, `found` or `not_found`, and for a found one
the fields, as `lookup_<service>_<field>` (see
[Log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki)). The decisions search takes
them, `lookup_abuseipdb_score:>=75`, also over older decisions in your log
system. A client none asked has none of them, so `lookup_abuseipdb_score:0`
never finds one AbuseIPDB was not asked about, and `NOT
lookup_abuseipdb:found` finds those too. The decision's page shows each
answer, with a link to the address at the service, and `tempeh ctl why`
prints it. *system* → *status* lists each lookup turned on.

## GreyNoise

[GreyNoise](https://www.greynoise.io) watches who scans and attacks the
internet at large. It is one of the [lookups](#lookups):
`lookups.greynoise` turns it on, and rules read its answer as
`client.lookups.greynoise`:

```yaml
lookups:
  greynoise:
    enabled: true
    daily_limit: 100   # lookups a day, all workers together with cluster.redis
```

```yaml
# policies/default.yaml ships this, in shadow mode
- id: greynoise-malicious
  title: GreyNoise saw this address attack the internet
  when: client.lookups.greynoise.classification == "malicious"
  score: 30
  mode: shadow
```

**What rules see.** `known` turns true once the address was looked up, and
`found` says whether GreyNoise has seen it. Then:

| Field | Means |
| --- | --- |
| `classification` | `benign`, `malicious` or `unknown`; empty for an address it never saw |
| `noise` | it scans the internet at large |
| `riot` | a common business service (a CDN, a cloud's crawler) |
| `name` | who it is, as GreyNoise says (Shodan.io) |
| `last_seen` | the day GreyNoise last saw it scan |

It is a third party's word: the shipped rule only scores, and starts in
shadow.
The decision's page links the address to GreyNoise's own page on it.

**The limit.** GreyNoise's free community API answers few lookups: 25 a
week without a key, 50 with a free one, and an address it never saw counts
too. tempeh spreads them as for every lookup.

**The key** is optional. It goes under *service keys* on the dashboard,
kept as a secret (in the data directory, never in tempeh.yaml, never shown
again), or in `TEMPEH_GREYNOISE_KEY`, which wins. It is sent to GreyNoise
only: the lookups go to `api.greynoise.io`, and a list with the key to a
`greynoise.io` address.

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

**From before.** GreyNoise had a section of its own, `greynoise:`, and rules
read `client.greynoise`. tempeh now refuses to start with that section and
says where it went: move `enabled`, `daily_limit`, `min_score` and `cache`
to `lookups.greynoise`, and change rules from `client.greynoise.<field>` to
`client.lookups.greynoise.<field>` (`seen` is now `found`). Its log fields
are `lookup_greynoise` and `lookup_greynoise_<field>`, as for every lookup,
so a saved search on `greynoise:malicious` becomes
`lookup_greynoise_classification:malicious`. A key set on the dashboard
stays: it was the service key all along.

## Reports to AbuseIPDB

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
`client.lookups`): AbuseIPDB does not take reports on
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

**By hand.** An address that does harm but no reported rule caught can be
reported by hand: its address, what it did (the categories) and, if you
like, a line of your own, which goes before the fixed sentence (`Scanned
for /wp-admin: reported by hand from a self-hosted web application gateway
(tempeh)`, then your `comment`). It goes at once, also in a dry run or with
`enabled: false`, and outside `daily_limit`, which is there against a flood
of blocks. The check comes first: what it says against the address is
shown, and only *report anyway* sends it over that. An address on no public
network, in `trusted_proxies`, `kernel.never_escalate` or
`dashboard.mcp.allow_from`, or your own, is refused. After it, no automatic
report of the address follows within `cooldown`. Each one is in the audit
log.

**On the dashboard,** *configure* → *integrations* → *AbuseIPDB*, under
its lookup (admins), turns it on, the dry run off, and sets the daily limit
and the `comment`, with what a report then says. It lists the rules it
reports and as what (a shadow rule is marked: reported once enforced);
*leave out* writes `[]` for one. Under *Set here* are the entries of
`rules`, each with how many loaded rules it fits: add a rule id, a pattern
or a tag with its categories (none leaves them out), or take one out, and
the rule's own `report:` holds again. Below are the form to report by hand
and the latest outcomes with why one was left out. With
[Redis](several-hosts-redis.md) they are every worker's, each with its
node; an outcome that missed Redis is still listed by the worker that had
it. Each report, dry or sent, is also an app log line. The API is `GET /api/reports`,
`PUT /api/reports/abuseipdb` (`comment`, and `rules` by key: a list of
categories, or `null` to take the entry out) and
`POST /api/reports/abuseipdb/send` (`ip`, `categories`, `comment`,
`anyway`); a reload takes `reports` up.

## Keeping the SigmaHQ rules current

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
[written there](changing-things-from-the-dashboard.md#written-into-tempehyaml) where tempeh may write its config
file, else kept in `state.rule_modes_file`. `check` and `simulate` read
both, and one in the data directory, made before tempeh wrote its file,
stands over the file's.

---

