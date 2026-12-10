# Caching

A page that a thousand visitors ask for at once costs the upstream a
thousand answers, though each is the same. tempeh can keep the answers the
upstream says may be shared, and give them from memory. The upstream then
answers a page once while it holds, once for all who ask while it is
being fetched, and not at all while it is down and a kept answer stands
in.

```yaml
cache:
  hosts: [www.example.com, "*.example.org"]   # or ["*"]: every host tempeh serves
```

Off by default. Applied on reload.

## On the dashboard

*protect* → *cache* shows, for the window and host picked, the share of
the requests on the cache's hosts it answered, and how many requests and
bytes it spared the upstream, adding up over time. Under it stands what
the worker answering keeps (answers, memory), and the purges of the last
hour. An operator purges there.

## What is kept

Only what the upstream makes public: an answer with `Cache-Control:
public` or `s-maxage`, and a time to keep it (`s-maxage`, `max-age` or
`Expires`). tempeh never guesses a time, and never keeps by a file's
name. An answer an app made for one visitor and forgot to mark goes to
that visitor alone.

| Never kept | Why |
| --- | --- |
| `private`, `no-store`, `no-cache` | the upstream says so |
| an answer that sets a cookie | it is someone's |
| `Vary: *`, a part (`206`), trailers, `text/event-stream` | it cannot be given again as it is |
| an error the upstream did not make public | `500`, `502`, `503`, `504` never |
| larger than `max_object_mb`, or slower than 30 seconds to come | it streams to its visitor and is not kept |

Requests the cache does not answer go upstream as they would without it:
another method than `GET` or `HEAD`, a request with `Authorization`, with
cookies, for a range, or with `If-Match`, and one with a header that says
who the visitor is: an API key (`X-Api-Key`, `X-Auth-Token`), or what a
proxy that signed the visitor in tells the app (`X-Forwarded-User`,
`Remote-User`, `Cf-Access-Jwt-Assertion` and the like). tempeh's own cookies (the
challenge's, the visitor cookie, a sticky upstream's) do not count: the
upstream never sees them. A client's own `Cache-Control: no-cache` is not
heeded, or anyone could send every request past the cache.

A `POST`, `PUT`, `PATCH` or `DELETE` the upstream answers without an
error drops what is kept of its address, and of the address its
`Location` or `Content-Location` names on the host. An answer to one of
those addresses that was on its way meanwhile is not kept; nothing else
is touched, so a busy form does not keep the rest of the site from
being kept.

## The rules first

The cache stands behind the rules, not in front of them. A request they
block, tarpit or challenge never reaches it. One they let through gets
what the upstream would have answered it. Rate limits, bans and swarms
count it as they count any other.

What tempeh reads of an answer, or must see go upstream, is never given
from the cache: a login endpoint's requests, a path that starts a
session, MCP.

## Rules for paths

Where the upstream does not say what may be kept, such as files that never
change under their names, a rule says it. The first rule that matches the
normalized path decides.

```yaml
cache:
  hosts: ["*"]
  rules:
    - {host: shop.example.com, path: /cart/**, bypass: true}
    - {path: /assets/**, ttl: 24h, ignore_cookies: true}
    - {path: "/*.css", ttl: 1h}
```

| | |
| --- | --- |
| `path` | segment by segment, as in [costs](costs.md#costs): `*` one segment or part of one, a final `**` any number |
| `host` | a name or `*.domain`; without it, every host of `hosts` |
| `ttl` | keep the answers this long, whatever time the upstream gives them |
| `ignore_cookies` | the paths are the same for everyone: their requests go upstream without cookies, one with cookies is answered from the cache too, and no cookie the upstream sets for them reaches the visitor (it would take the place of the visitor's own session) |
| `bypass` | never kept, never given from the cache |

A rule keeps only what the upstream does not forbid (`private`,
`no-store`, `no-cache`, a cookie set), and only a success or a permanent
redirect: a 404 kept for a day would outlive the file that came back.

## One request upstream

While a page that is not kept yet is being fetched, the other requests
for it wait for that answer, and get it, instead of asking the upstream
too. If the answer may not be kept (it sets a cookie, it is not public),
each waiting request goes upstream itself, and for two minutes the
address goes straight there without waiting. A failed fetch sends each
waiting request upstream itself, as if there were no cache.

## Past its time

An answer past its time is asked for again with its `ETag` or
`Last-Modified`. When the upstream answers `304`, the kept body is given
again and kept anew.

Two directives of the upstream let a kept answer stand in a while longer
([RFC 5861](https://www.rfc-editor.org/rfc/rfc5861)):

| | |
| --- | --- |
| `stale-while-revalidate=60` | for up to a minute past its time, the kept answer is given at once while one request asks the upstream in the background |
| `stale-if-error=600` | for up to ten minutes past its time, the kept answer is given while the upstream fails: no answer, `500`, `502`, `503` or `504` |

Where the upstream says nothing of errors, `stale_if_error` (one hour by
default; `0s` for never) does it for it. It does not apply to an answer
with `must-revalidate`, `proxy-revalidate` or `s-maxage`. Those say not to
give it past its time, and tempeh doesn't, not even with the upstream's
own `stale-*` (`must-revalidate` takes those back too).

A visitor's own `If-None-Match` or `If-Modified-Since` is answered by
tempeh, `304` where it holds. Upstream, the cache asks for the whole
answer, to keep it.

## Which answer for which request

An answer is kept under its host and its path and query as they go
upstream, apart for each upstream, each mount of a route, and each form (a page an agent asked as
[Markdown](markdown-for-agents.md#markdown-for-agents) is kept apart from
its HTML).

It is kept apart, too, by what the request says in the headers an app
writes its links and redirects by, or routes by: the `Host` the visitor
sent, `X-Forwarded-Host`, `-Proto`, `-Prefix`, `-Port`, `-Server`,
`X-Original-URL`, `X-Rewrite-URL`, method overrides and the like. A
visitor who sends them (through a CDN in front, which passes them on)
gets an answer of their own, and poisons no one else's.

The upstream's `Vary` keeps answers apart by the request headers it
names, up to eight answers an address. An answer compressed (`gzip`,
`br`) is given only to a client that takes that coding, even when the
upstream forgot `Vary: Accept-Encoding`.

> [!WARNING]
> tempeh sends the upstream who the client is (`X-Real-IP`,
> `X-Forwarded-For`, and with `network` its country) and what it
> judged (`X-Tempeh-Category`, `X-Tempeh-Score`). An app that makes a
> public answer by them (a page by country, another for bots) must say
> `Vary` for them, or not make it public: otherwise the first visitor's
> answer is everyone's.

## Memory

Each worker keeps its own answers, in memory, `max_mb` of them at most
(256 by default); the answer used least lately goes first. A restart
empties the cache.

An answer is read whole before it is kept, so only so much is read at
once: a quarter of `max_mb` between all the answers on their way. Past
it, an answer streams to its visitor and is not kept (`busy`).

What a slow visitor has not read yet counts too. An answer read but not
kept (too large, too slow) holds its part of that quarter until its
visitor has it, and an answer pushed out of the cache while visitors
still read it counts within `max_mb` until they are done: the cache
keeps less meanwhile. So clients that read slowly cannot hold more
than `max_mb` and its quarter, and `limits.send_timeout` cuts off one
that reads nothing.

```yaml
cache:
  max_mb: 256          # memory each worker keeps answers in
  max_object_mb: 8     # the largest answer kept
  stale_if_error: 1h   # 0s: never
```

## Purging

A new release of a site's files, under a rule's long `ttl`, would wait out
the old ones. A purge drops what every worker keeps of a host, or of the
paths under a prefix there, by the visitor's path:

```sh
tempeh ctl cache purge www.example.com /assets/
tempeh ctl cache purge all          # every host
tempeh ctl cache                    # what this worker keeps, and the purges
```

The path is a prefix as written, with every query: `/blog` takes
`/blogroll` too, `/blog/` only what is under it. The host is a name,
`*.domain` or `*` (`all`).

The worker asked purges at once; the others on their next sync
(`cluster.sync`, a second), through the data directory they share or
Redis. An answer that was on its way from the upstream while a purge ran
is given, not kept. A purge is kept an hour, so a worker that was away
applies it when it comes back; past a thousand in that hour, the oldest
go. `POST /v1/cache/purge` takes an operator.

## Seeing it

Each decision says what the cache did, and why it kept nothing or let the
request past:

| `cache` | |
| --- | --- |
| `hit` | given from the cache |
| `miss` | asked upstream, and kept if it may be |
| `expired` | kept, past its time, asked upstream anew |
| `revalidated` | kept, past its time; the upstream said it still holds (`304`) |
| `updating` | kept, past its time, given while it is asked again |
| `stale` | kept, past its time, given since the upstream failed |
| `bypass` | a request the cache does not answer |
| `dynamic` | asked upstream; its answer may not be kept |

The search finds them (`cache:hit`, `cache_reason:set_cookie`), and
[log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki)
sends both. Prometheus counts them in `tempeh_cache_total{outcome}` and
`tempeh_cache_collapsed_total`, and shows the memory in
`tempeh_cache_bytes` and `tempeh_cache_entries`. `/v1/stats` has, per step
and in `totals`, the requests on the cache's hosts (`cache_requests`),
those it answered (`cached_requests`) and the bytes it sent
(`cached_bytes`), for one host too.

The connections tempeh keeps open to the upstream spare it work as well:
*system* → *status* shows, for each address, how many of its requests'
connections were reused ([Balancing](routes-and-backends.md#balancing)).

An answer given from the cache costs the upstream nothing. The
[cost model](costs.md#costs) learns nothing from it, and the
[waiting room](waiting-room.md#opening-by-itself)'s measure of the upstream
does not count it. A kept answer that stood in for a failing upstream
counts as the failure it was.

## Turned off

A deployment that wants no response cache at all sets
`features.cache: false` in tempeh.yaml (see
[Turning features off](configuration.md#turning-features-off)). No request
is then answered from the cache nor kept, what it kept is dropped on the
reload, and the dashboard, the admin API, the MCP tools and `tempeh ctl`
show nothing of it. `cache` stays checked, so turning it on again finds
it as written, with nothing kept from before.
