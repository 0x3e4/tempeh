# Running it for real

A checklist for production. All options are documented in
[`deploy/tempeh.yaml`](../deploy/tempeh.yaml).

## TLS and JA4

Point `tls.cert`/`tls.key` at real certificates, or one per site (see
[Several sites](quick-start.md#several-sites-one-certificate-each)). tempeh must terminate
TLS itself to compute JA4.

If something else terminates TLS (a CDN or load balancer), set
`trusted_proxies`. If that component can compute JA4 (e.g. the
nginx/HAProxy JA4 modules), set `ja4_header` too. A CDN tempeh knows
by name takes a secret header besides (`proxy_proof`), and `setup.sh`
sets both up: see [Behind a CDN](behind-a-cdn.md#with-setupsh).

## Never expose the admin API

Bind it to localhost or an internal network. It is authenticated with a
token, but it can ban and unban.

## Plain TCP, never Multipath TCP

Go listens with MPTCP by default where the kernel has it. tempeh's
listeners (edge, admin API, dashboard) turn it off, and the module's
`godebug multipathtcp=0` keeps it off for any other socket.

CVE-2026-98432, a Linux TCP bug that gives remote root, was shown through an
MPTCP listener. The bug itself is in the kernel's IPv4 TCP code: keep the
host's kernel current, whatever listens on it.

## Start in shadow mode

Put anything you're not sure about in shadow mode, then compare
`tempeh ctl events -action shadow` and `tempeh simulate` against real
traffic.

### When a rule in shadow is ready

For each rule in shadow, tempeh works out every decision it matched again
as if the rule had been enforced, with the request's enforced rules and the
thresholds in effect, and keeps the last seven days of it. Each match is
one of these:

| | |
| --- | --- |
| it would have stopped | let through, and enforced it would have blocked, challenged, tarpitted or sent it into the labyrinth |
| stopped anyway | another rule or a ban stopped it already, or only a bypass let it through: enforcing adds nothing there |
| it would have let through | an `allow` rule, on what the rules stopped |
| on the response | a rule on the response: it would have held the request against the client's next ones |

A challenge the client solved before still spares it a challenge, and
only that: a rule that blocks counts as stopping it. Limits, a failed
answer to a challenge and a ban for a repeat offender are not the rules'
doing, and no `allow` rule undoes them.

Of what it would have stopped, it counts what looked like a visitor's: let
through, not banned, answered below 400 by the site, a low score (under
half the lowest threshold that acts), and no other rule, in shadow or not,
finding it suspicious. That is the measure [anomalies](anomalies.md#what-it-learns)
learn what is normal by. Verified bots, search engines among them, count
apart. Then it says:

| Verdict | When |
| --- | --- |
| safe | it would have stopped something, none of it a visitor's or a verified bot's |
| changes nothing | all it matched was stopped anyway, or its points reached no threshold |
| a few visitors | at most five requests that looked like visitors', and at most 1% |
| visitors, verified bots | more of them, or any verified bot |
| lets through | an `allow` rule that would have let through what tempeh stopped |
| no hits | it matched nothing this week |

Under *rules*, the column *if enforced* shows the verdict; a click opens
the week: the counts, the hosts, the newest requests it would have stopped
for a visitor or a verified bot (each opens its decision), the way to its
decisions and to those that looked like visitors', and *enforce*. Above the
list, how many rules in shadow are safe, and a link that shows only those.
`tempeh ctl rules` has the verdict too, and `GET /v1/rules` the whole week
as `if_enforced`.

"Looked like a visitor" is a measure, not a proof: a careful scanner that
asks for ordinary pages looks the same, and a visitor the site answered
with a 404 does not count. The examples are there to look at before you
enforce. A rule on the response cannot stop the request it matched. A
rule you edit (its condition, phase, rate, action or score) starts its
week over; one you only switch between shadow and enforce keeps it. The
counts survive a restart and an update: they are kept every hour and as
tempeh stops, in a file next to the stats and in Redis, and every worker
counts every worker's decisions. A visitor is counted by a hash of its
address under a random key kept with them, never by the address. A week
tells more than a day: the verdict says when it watched for less than two
days.

## Shared addresses

Behaviour and reputation are tracked per IP (per /64 for IPv6). Many users
behind one NAT share a reputation, so keep `block_penalty` moderate if that
applies to you.

Someone holding a large IPv6 allocation (a /48) can rotate through many
/64s, and a scraper in a cloud through its IPv4 addresses. tempeh also
counts each client's network (the /48, and the /24 of a hosting network,
see [Networks](swarms.md#networks)) and the [swarms](swarms.md#swarms) of clients that look
alike, so the next address meets what the others earned; the default rules
that act on it (`network-rotation`, `network-reputation`) start in shadow
mode. An internet provider's IPv4 range is not counted: it is many
households.

## Fail-open

With `fail_open: true` (the default), an internal error lets the request
through rather than taking your site down, and a rule that errors (a
header it reads left out) is skipped.

With `false`, such a rule counts as matched if it is enforced and blocks,
tarpits or challenges, so a client can't make it fail on purpose.

A rule's error is kept with the decision without CEL's message: CEL quotes
the value it failed on (`ip()` of a header, `timestamp()` of a query
value), and that could be an API key, a token or an address the event
redacts or pseudonymizes. Kept is `evaluation failed (the message is left
out: it can quote the request)`, or CEL's message when it names only
kinds (`no such overload`). Rule exceptions, `rate.by` and route
conditions do the same. To see why a rule fails, paste it with the request
into the rule tester, which shows the whole message.


**A request too large for a rule's cost limit** counts as matched by it
either way, if the rule blocks, tarpits, challenges or sends to the
labyrinth: the client sizes the request, and a few dozen kilobytes of
padding in a cookie would otherwise switch the rule off. In shadow mode
it counts towards what enforcing would do. A rule that scores or allows
is skipped then. The trace names the rule and its cost limit, and the
rule tester counts such a request as matched. A route's `when` past its
cost limit refuses the request rather than letting it fall to the route
after it.

The shipped rules stay within their limits for an ordinary address of 60
KB, about as much as tempeh takes: a picture in the path, a dashboard's
state in the query. Cookies or a query with a PHP session may have 35 KB,
a path with a folder that begins with a dot 20 KB.

A rule of your own that would not stay within its limit with 8 KB in the
path, query and cookie each (a long regex over the whole path) is named
when the rules load: in the log, in `tempeh check`, in the answer to a
reload (`ctl reload`, the dashboard). Make its costly part wait behind a
cheap condition.

## Slow clients

| Limit | Default | What it bounds |
| --- | --- | --- |
| `limits.buffer_body` | 64 KiB | request bodies up to this are received completely before anything goes upstream; of larger ones, this much is read first |
| `limits.read_timeout` | 60 s | every request must arrive within it; 0 sets no bound, also not on a visitor that stops sending its body |
| `limits.send_timeout` | 60 s | each write of an answer: a client that takes nothing of it for this long is cut off; 0 sets no bound |
| `limits.max_inflight_per_client` | 256 | requests in flight for one client; beyond that it gets 429 |

Raise the timeout if you accept large uploads over slow links. Raise the cap
if many users share one address and you can't set `trusted_proxies`.

`send_timeout` bounds a write, not the answer: a large download over a
slow link takes as long as it needs, and a stream (server-sent events,
gRPC) may wait on its upstream between two writes for longer. A client
that stops reading is cut off, so it does not hold the answer, its
upstream connection or the cache's memory. Needs a restart.

## HTTP/3 behind a CDN

tempeh can serve [HTTP/3](quick-start.md#http3) itself as the first hop
(`listen.http3`). Clients that offer HTTP/3 use it only where the endpoint
announces it (`Alt-Svc` or a DNS HTTPS record), and fall back to TCP
otherwise.

Whatever terminates HTTP/3 in front of tempeh (Cloudflare, nginx with
`listen 443 quic`) forwards plain HTTP to it, so QUIC and QPACK never reach
tempeh. Don't let anything on the host answer UDP 443 *past* tempeh. Kernel
blocks cover UDP as well.

## What gets stored

Events redact:

- credentials in headers: those in `events.redact_headers`, and any whose
  name contains token, secret, password, apikey, auth, session, credential,
  signature, jwt, assertion or oidc-data (an identity proxy's
  `Cf-Access-Jwt-Assertion`, `X-Amzn-Oidc-Data`) or `-proof` (a proxy's
  secret);
- cookie values;
- query parameters whose names look secret (`events.redact_query_params`),
  also inside URLs: a parameter that holds a URL (`to=`, `next=`), and the
  `Referer`.

Secrets inside the path itself (`/reset/<token>`) are stored as they are.

---

