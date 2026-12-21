# Network

How requests travel from the client through tempeh to the upstream, for
what needs more than plain HTTP. Most of it works without a setting:
tempeh listens on IPv4 and IPv6, WebSockets pass, and bodies are bounded
by [`limits.body.max_size`](request-bodies.md#request-bodies). The
`network` section turns on what does not: gRPC, and what tempeh tells
the upstream of the client beyond its address.

```yaml
network:
  grpc: true                     # every host
  country_header: X-Tempeh-Country
  hosts:
    "*.example.com": {grpc: false}
    api.example.com: {grpc: true, pseudo_ipv4: add}  # the closest name decides
```

Applied on reload. A host's entry changes only the keys it names; the
rest stay as for every host.

| | Where |
|---|---|
| IPv4 and IPv6 | tempeh listens on both where `listen.https` and `listen.http` name a port only (`:443`). An IPv6 client is tracked, capped and banned by its /64 ([How a decision is made](how-a-decision-is-made.md#how-a-decision-is-made)). |
| WebSockets | pass as they are, with `timeout.idle` per route ([Timeouts](routes-and-backends.md#timeouts)) |
| Upload size | `limits.body.max_size`, for every host or one ([Request bodies](request-bodies.md#body-limits-per-host)) |
| gRPC | `network.grpc`, below |
| The client's country, True-Client-IP, a pseudo IPv4 | `network.country_header`, `true_client_ip`, `pseudo_ipv4` ([What the upstream is told](#what-the-upstream-is-told)) |
| Method override headers | `network.method_override` ([Method override headers](#method-override-headers)) |
| Network errors | browsers report what failed on the way ([Network errors](network-errors.md#network-errors-browsers-report)) |
| Onion services | Tor Browser is pointed to your onion service ([Onion services](onion-services-tor.md#onion-services-tor)) |

## gRPC

A gRPC call is a POST with the `Content-Type` `application/grpc`
whose answer ends in trailers. tempeh reads the type as gRPC servers do:
in any case, alone or followed by `+` (`application/grpc+proto` and the
like) or `;`, and on any of the request's `Content-Type` headers. A
client speaks HTTP/2, but tempeh takes a call over HTTP/1.1 as one too:
what counts is what the upstream gets.

Without `network.grpc`, such a call goes on as any request: to an
`http://` upstream over HTTP/1.1, which no gRPC server takes, and to an
`https://` one over HTTP/2 where it offers that. Its messages are read
for the rules all the same, decompressed by the call's `grpc-encoding`
as below, so a compressed message hides nothing there either. Some gRPC
servers (those on gRPC's C core) take a call whatever its
`Content-Type`, so any request with a `grpc-encoding` other than
`identity` is read this way too, beside the body as it came. A request
with two `grpc-encoding` headers is refused, as one with two
`Content-Type` or `Content-Encoding` headers is: tempeh would read the
first, a gRPC server the last. Where
`network.grpc` is on, tempeh changes three things for these calls.

**HTTP/2 to the upstream.** To an `http://` address without TLS (h2c,
with prior knowledge), to an `https://` one over TLS, also with
`upstream_sni_from_host`. An upstream that speaks no HTTP/2 fails the
call. Other requests to the same upstream keep their HTTP version.

Any client may label a request gRPC, so a call the upstream fails does
not count against it: no address is left out for it, and it opens no
[waiting room](waiting-room.md#opening-by-itself). Only an upstream that
cannot be reached, or does not answer in time, counts as failing then.
The call's event says why it failed.

**The body streams from the start.** Other bodies are read up to
`limits.buffer_body` before the rules run. A client that streams may send
one message and wait for the answer, or wait for the upstream to speak
first, so the rules judge a call before its body. As each of its first
messages comes, they judge it again with what came, and only then does
the upstream get it ([What the rules see](#what-the-rules-see)). What
follows is inspected as it streams: `limits.body` holds all the same, `max_size`
included, and a body that breaks a limit is cut off.

**tempeh's own answers come as a gRPC status.** Blocked, challenged, the
upstream not reachable: a gRPC client could only report such an answer as
an unexpected HTTP status. tempeh answers with HTTP 200, `grpc-status` and
`grpc-message` in the headers (the Trailers-Only form), and no body. The
message carries the request's reference, as `tempeh ctl why` takes it. An
upstream's answer that is no gRPC answer, an error page of a proxy behind
tempeh, becomes a status the same way.

| HTTP status | gRPC status |
|---|---|
| 400 | 13 `INTERNAL` |
| 401 | 16 `UNAUTHENTICATED` |
| 403 | 7 `PERMISSION_DENIED` |
| 404 | 12 `UNIMPLEMENTED` |
| 429 | 8 `RESOURCE_EXHAUSTED` |
| 502, 503, 504 | 14 `UNAVAILABLE` |
| any other, and a 200 that is no gRPC answer | 2 `UNKNOWN` |

The mapping is gRPC's own, with one change: gRPC maps 429 to
`UNAVAILABLE`, which a client retries at once. `RESOURCE_EXHAUSTED` is
what gRPC servers give for a rate limit. The decision, the statistics and
the search keep the HTTP status.

### Long streams

A call that streams for long meets the limits of any request:

| | |
|---|---|
| Sending | the whole request, its stream included, has `limits.read_timeout` (60 s). A route's `timeout.read` gives a stream up to 24 hours. |
| Answering | `timeout.response` bounds the wait for the answer's headers. What follows takes as long as it takes, but a write the client takes nothing of for `limits.send_timeout` (60 s) ends the call. |
| Open calls | each counts against `limits.max_inflight_per_client` (256) while it is open. |
| Waiting room | a call counts in the host's load until its answer's headers came, as a stream may stay open for hours ([Opening by itself](waiting-room.md#opening-by-itself)). |

```yaml
routes:
  api.example.com:
    - path: /chat.Chat/          # a service whose calls stream for hours
      upstream: http://chat:50051
      timeout: {read: 8h}
```

### What the rules see

The rules judge a call first on its path (`/package.Service/Method`),
its headers and the client, with an empty `body.text`. Then, as each of
its first messages comes whole, they judge it again with all its messages
so far as `body.text`, without their 5-byte prefixes. A protobuf message
carries its strings as they are, so a rule on `body.text` finds them.
Each message is held back meanwhile: the upstream gets it only once the
rules let it through.

They judge it so until `body.text` is full (4 KB, as for any body), eight
times at most, or the body ends. A client that sends more small messages
than that has the rest pass unjudged; a rule that must see every message
belongs in the service itself. Later messages are inspected for
`limits.body` as they stream, and not judged by the rules again. A
message larger than `limits.buffer_body` is judged as far as that; its
rest passes on, and the message after it is judged as one.

A compressed message is judged as the upstream reads it, decompressed by
the call's `grpc-encoding` (gzip or deflate). One tempeh cannot read
(another encoding, none declared, or not what it says) breaks
`limits.body` as `grpc_encoding`: refused, or noted in shadow, as a JSON
body in UTF-16 is. `Content-Encoding` means nothing to gRPC, and tempeh
applies none.

Judging again counts nothing twice. A rate or a correlation counts the
call once: where it held at first, it is not counted again, and where it
holds only on the messages, it counts the call then. The bots page and a
challenge the client solved earlier hold as they did. What the
rules refuse then, or would challenge, refuses the call: the decision is
theirs, with the reason starting "on the call's first messages". What
they would refuse in shadow is noted beside the decision. Where the
upstream answered before (a stream it opens, or an answer to an earlier
message), the client has had that answer, and the decision says the call
was cut off after it.

This is also why a client gains nothing by labeling another request as
gRPC: its body is judged before the upstream gets it, as any body is. Nor
by sending empty messages before its payload: they are neither judged
nor counted among the eight. Nor by compressing them.

A gRPC client solves no challenge. A challenge reaches it as
`PERMISSION_DENIED`, so allow your API clients by a rule (an API key
header, an address range) where the bot score would challenge them.

### What does not pass

gRPC clients speak HTTP/2 to tempeh: on `listen.https`, or HTTP/3 on
`listen.http3`. `listen.http` speaks HTTP/1.1 only. A call that comes
over HTTP/1.1 all the same (a proxy in front that bridges gRPC to plain
HTTP) is a call to tempeh, and goes on to the upstream over HTTP/2 with
its trailers back. A CDN that speaks HTTP/2 to its origin over TLS
passes gRPC as it is. A client's `Upgrade: h2c` is never
passed on: requests on such a connection would never pass tempeh.

gRPC-Web (`application/grpc-web`) is an ordinary HTTP request and passes
as one, with or without `network.grpc`.

### gRPC-Web and Connect

gRPC-Web and Connect's streaming calls are ordinary HTTP requests to
tempeh, with or without `network.grpc`: their bodies are read ahead
like any other. Their messages come in gRPC's envelopes all the same,
and the rules see them in `body.text` as the service reads them, without
the 5-byte prefixes and decompressed:

| Content-Type | How the messages are read |
| --- | --- |
| `application/grpc-web`, `application/grpc-web+proto` | compressed ones inflated by `grpc-encoding` |
| `application/grpc-web-text`, `application/grpc-web-text+proto` | base64-decoded first (whole or in padded pieces; spaces and line breaks skipped, the URL alphabet read too), then as above |
| `application/connect+proto` and any other codec | compressed ones inflated by `connect-content-encoding` |

The type is read as these services read it: in any case, and after any
space before it, Unicode's too. So a client gains nothing by sending its
message in a body as base64 text or by compressing it the way the
protocol allows. A compressed message tempeh cannot read (Connect's `br` or
`zstd`, gRPC's `snappy`) breaks `limits.body` as `grpc_encoding`, as for
gRPC. Two `Connect-Content-Encoding` headers are refused, as two
`Grpc-Encoding` headers are: one service would read the first, another
the last. Connect's unary calls (`application/proto`,
`application/json`) compress with `Content-Encoding`, as any body does.

One way is not read: Connect's unary GET, which a method marked free of
side effects takes with its message in the query
(`?connect=v1&encoding=json&base64=1&compression=gzip&message=…`). The
rules see that message only as `req.query` and `req.query_decoded`,
neither base64-decoded nor inflated, and `body.text` stays empty. Where
such methods are reachable, match the query, or refuse a GET with
`message=` and `base64=1` or `compression=` for the service's paths.

Where one body may be read more than one way, the rules read it every
way, each with its share of the 4 KB: under `Content-Encoding`, the
messages as they came and with that undone (a service behind a filter
that decompresses requests); gRPC-Web text that stops being base64,
decoded as far as it went and as it came; and, under the text's type,
binary messages too, which a gRPC server takes whatever the type.

> [!NOTE]
> A Connect streaming call is read ahead like any request. A call that
> sends one message and waits for the answer before it sends the next
> gets no answer until its body ends or fills `limits.buffer_body`, and
> tempeh's read timeout may end it first. For streaming both ways, use
> gRPC with `network.grpc`.

## What the upstream is told

tempeh tells the upstream who the client is in `X-Real-IP` and
`X-Forwarded-For` ([In front of your reverse proxy](quick-start.md#in-front-of-your-reverse-proxy)).
Three settings tell it more, for every host or one, each off by default:

```yaml
network:
  country_header: CF-IPCountry   # a name your app reads
  true_client_ip: true
  pseudo_ipv4: add               # off, add or overwrite
```

| Setting | The upstream gets |
|---|---|
| `country_header` | the client's country under that name: its ISO code, `XX` where none is known, `T1` for Tor |
| `true_client_ip` | `True-Client-IP`, the address `X-Real-IP` has |
| `pseudo_ipv4: add` | for an IPv6 client, `X-Tempeh-Pseudo-IPv4` |
| `pseudo_ipv4: overwrite` | for an IPv6 client, the pseudo IPv4 where its address was: `X-Real-IP`, `X-Forwarded-For`, `True-Client-IP`, and what a trusted proxy names it in (`CF-Connecting-IP` and the like); its address in `X-Tempeh-Client-IPv6` |

Every request also carries `X-Tempeh-Edge-Client`: a mark of the tempeh
process and the client's address, IPv6 as it is. It is for tempeh's own
listeners behind a route ([MCP access](mcp-access-to-tempeh.md#through-tempehs-own-edge));
an app can leave it alone. The mark is no secret and safe to log: it counts
only on a connection tempeh itself opened.

The country is `client.country`, as the rules see it: from
`geoip.header` where a trusted proxy sends one, otherwise from
`geoip.database`. Without either, every client's is `XX`. The header
may have any name but one HTTP or tempeh already uses (`X-Real-IP`,
`X-Forwarded-*`, `Content-*`, `X-Tempeh-*` but `X-Tempeh-Country`), or
one where a proxy names the client or who signed in (`CF-Connecting-IP`,
`X-Original-URL`, `Remote-User`, `X-Auth-Request-*`): an app that reads
the client there would read its country, on every host.

A pseudo IPv4 is for an application that keeps only IPv4 addresses. It
lies in 240.0.0.0/4, which no host on the Internet has, and comes from
a hash of the client's /64, so a network's addresses share it, as
tempeh counts them. A Tor circuit gets one of its own. It holds 28 bits:
now and then, two networks share one. An IPv4 client keeps its address.
The formula is public: the pseudo IPv4 is no secret, and an app should
not hold one against more than the network it stands for.

What a client sends under these names never reaches the upstream, in
any spelling (`X_Country` as well, which CGI-style servers read as
`X-Country`). A country header one host names is taken out on every
host, as another host's app may read it too. From a trusted proxy,
`True-Client-IP` and the country header are replaced by tempeh's.

Request trailers, the headers a client may send after the body (in
HTTP/1.1 after the last chunk), never reach the upstream either.
Neither the rules nor this filter see them. An HTTP/2 upstream would
get them as sent, and some servers (older Apache httpd, or with
`MergeTrailers on`) merge them into the headers an app reads, so a
client could put `X-Forwarded-For` there. gRPC sends no request
trailers, so nothing that works needs them; response trailers pass.

With [auth requests](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy),
your proxy passes the request on, not tempeh: none of this applies, and
your proxy must set or clear these headers itself.

> [!NOTE]
> A page your app makes by country needs `Vary` for the header, or the
> [cache](caching.md#which-answer-for-which-request) gives the first visitor's page to all.

## Method override headers

Some frameworks run a POST as the method a header names: Laravel,
Symfony, Rails, ASP.NET and Express's method-override read
`X-HTTP-Method-Override`, OData reads `X-HTTP-Method`, others
`X-Method-Override`. tempeh judges the method the request came with.
A rule, a route's `methods` or the API check would let a POST through
that the app runs as DELETE.

So by default tempeh takes these headers away, in any spelling
(`X_HTTP_Method_Override` too). The app runs the POST tempeh judged.
An app that needs them gets them with `keep`, for every host or one:

```yaml
network:
  method_override: drop          # drop or keep
  hosts:
    api.example.com: {method_override: keep}
```

With `keep`, tempeh judges a POST as the method
`X-HTTP-Method-Override` names, in the rules, the routes, login
endpoints and the API check, and passes the headers on. Only what
every framework reads alike counts:

- one `X-HTTP-Method-Override` line naming PUT, PATCH, DELETE, OPTIONS,
  LINK or UNLINK, without case;
- `X-HTTP-Method` and `X-Method-Override` once each, naming the same,
  or not at all;
- none of them named in `Connection`, which would take it away on the
  way.

Anything else goes, and the POST is judged as it is: a list
(`DELETE, PUT`) or two lines, which Rack and Symfony refuse; another
word; GET and HEAD, which Symfony 8 ignores; `X-HTTP-Method` alone,
which most frameworks do not read. gRPC calls, MCP endpoints (MCP
servers run the POST) and other methods never keep them. A spelling with `_` always goes.

Set `keep` only for an app that reads the header. On one that does not,
tempeh would judge a method the app never runs.

The `_method` parameter does the same in the query and the body:
Symfony reads it from the query and a form (`POST /x?_method=DELETE`),
Laravel from JSON too, Rails from a form. PHP reads ` _method`,
`.method` and `_method%00x` as `_method` too, Rack 2 `[_method]`. The
default rule `method-parameter` blocks a POST that names it. It is off,
as Laravel's own forms send it for PUT and DELETE. Turn it on where
your app reads the parameter and nothing of yours sends it:

```yaml
rule_modes:
  method-parameter: enforce
```

It sees the whole query, but only the body's first 32 field names in the
first `limits.buffer_body` bytes: a form padded past them hides one.
[`limits.body.deny_fields`](request-bodies.md#request-bodies) with
`_method` finds that exact name anywhere in a form or JSON, but not
PHP's other spellings. Some of Rack's readings stay open to both: a POST
without Content-Type, which Rack reads as a form, and an upload part
named by `Content-ID`, with a backslash in its quoted name or with
`name=` inside another quoted parameter (`x="; name=_method"`), as
Rack 2 reads it. Where the parameter matters, turn it off in the app.

With [auth requests](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy),
your proxy passes the request on as it is, and tempeh cannot take
headers away. A request with an override header it would not keep is
blocked; with `keep`, a valid one passes, judged as its method.

## On the dashboard

*configure → network* shows what `network` says for every host, the
hosts with settings of their own, and how tempeh listens: its
addresses, IPv4 and IPv6, HTTP/3, the largest request body, network
error logging and an onion service. An admin changes the settings
there, for every host or one, in the form under the settings for every
host; a host's value can be *as for every host*
again, and × takes its entry out. It is written into tempeh.yaml
([Written into tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml)).

`ctl` does the same:

```sh
tempeh ctl network
tempeh ctl network set all -grpc on -country-header CF-IPCountry
tempeh ctl network set api.example.com -pseudo-ipv4 add -true-client-ip inherit
tempeh ctl network set api.example.com -method-override keep
tempeh ctl network off api.example.com
```

The API is `GET` and `PUT /v1/network` ([Admin API](reporting-and-grafana.md#admin-api-reference)).
