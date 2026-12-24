# Client signals

Rotating through residential addresses makes every address look new, and
copying a browser's User-Agent costs a scraper one line. Some things it
doesn't change as easily: the headers a browser always sends, its HTTP/2
stack, its own operating system's TCP stack, the round trip to where it
really is, and whether it waits when asked to. tempeh measures them and
leaves the verdict to rules.

| Signal | Fields | Default rule |
|---|---|---|
| [The TLS hello](#the-tls-hello) | `tls.*`, `client.ua_tls_mismatch` | `ua-tls-mismatch` (40) |
| [Headers a browser always sends](#headers-a-browser-always-sends) | `client.browser_gaps` | `browser-headers-missing` (20), `browser-headers-missing-several` (another 20) |
| [The HTTP/2 stack](#the-http2-stack) | `h2.*`, `client.ua_h2_mismatch` | `ua-h2-mismatch` (20, shadow) |
| [The HTTP/1.1 stack](#the-http11-stack) | `h1.*` | `browser-host-not-first` (20, shadow) |
| [Waiting when asked](#waiting-when-asked) | `client.early_retries_1m` | `ignores-retry-after` (30) |
| [The TCP SYN](#the-tcp-stack-and-the-round-trips) | `tcp.*`, `client.ua_os_mismatch` | `ua-os-mismatch` (20, shadow) |
| [The round trips](#the-tcp-stack-and-the-round-trips) | `tcp.rtt_ms`, `tls.rtt_ms`, `client.rtt_gap_ms` | `relayed-connection` (20, shadow) |
| [Sent by a Cloudflare Worker](#sent-by-a-cloudflare-worker) | `req.headers["cf-worker"]` | `cloudflare-worker-relay` (30, shadow) |

Rules in shadow mode only record what they would do: watch `tempeh ctl
events -action shadow` before you enforce them.

## The TLS hello

Before a client sends a request over HTTPS, it says hello: the TLS
versions, cipher suites, extensions and signature algorithms it can use.
That list comes from its TLS library and settings, not from what its
User-Agent claims. The [JA4](https://github.com/FoxIO-LLC/ja4) writes it
down in three parts, `t13d1516h2_8daaf6152771_e5627efa2ab1`:

| Part | What it says |
| --- | --- |
| `t13d1516h2` (`tls.ja4_a`) | TCP or QUIC, the TLS version, a server name sent (`d`) or not (`i`), how many cipher suites and extensions, the first protocol (ALPN) |
| `8daaf6152771` (`tls.ja4_b`) | a hash of the cipher suites, sorted |
| `e5627efa2ab1` (`tls.ja4_c`) | a hash of the extensions, sorted, and the signature algorithms |

Where tempeh ends TLS itself, it keeps the hello unhashed too (`tls.ja4_r`,
JA4_r in FoxIO's terms): the cipher suites as rules read them in
`tls.ciphers`, the extensions in `tls.extensions`, the signature algorithms
in `tls.sig_algs`, each as 4-digit hex such as `"1301"`. As in the JA4, the
extensions leave out the server name (`0000`) and ALPN (`0010`): `tls.sni`
and `tls.alpn` say those, so `"0000" in tls.extensions` is never true. A JA4 from a proxy
in front (`ja4_header`) has no raw form, and these lists are empty then. A
hello with hundreds of values is not kept raw (over 1 KB); its JA4 is.

```yaml
- id: old-tls-library
  title: Offers RC4 or 3DES, which no current browser does
  when: tls.ciphers.exists(c, c in ["0004", "0005", "c011", "c007", "000a", "c012", "c008", "0016"])
  score: 30
  mode: shadow
```

A hash is one library and its settings: the same `ja4_b` from thousands of
addresses is the same software, whatever their User-Agents say.
`client.ua_tls_mismatch` is set when the hello is not the one of the
browser the User-Agent names: no hello tempeh could read, no HTTP/2
offered, no GREASE from a Chrome, Edge, Opera or Safari User-Agent, and,
from a Firefox one, no `record_size_limit` extension (`001c` in `ja4_r`),
which Firefox has sent since version 65 and Go's TLS, OpenSSL (curl,
Python) and rustls do not. That catches a browser User-Agent over a
script's TLS, as agent frameworks send through a gateway that makes every
connection anew in Go. Firefox on iOS is WebKit, and judged as Safari.

Two connections of a browser look different, and are judged by what they
are. A WebSocket offers HTTP/1.1 only. Only the whole handshake counts as
one, and if the upstream answers it with content instead of switching,
tempeh withholds that (a 502, `websocket-not-switched`): a browser would
not show it, a script that poses as one would. Over HTTP/3 no browser sends GREASE:
there a Chromium User-Agent needs certificate compression (`001b`), which
Go's QUIC does not offer, and of Safari nothing is said.

The same JA4 is the same TLS software and settings, never the same person:
every Chrome of one version on one system says the same hello. So a JA4
tells a script from a browser, and a client from the one it claims to be,
but it names no one, and a ban of a JA4 bans everyone who shares it. Some
parts give a client away on their own: a hello to an address and not a
name (`i`) is seldom a browser's; no first protocol (`00`) never is, since
every browser offers one; TLS 1.0 or 1.1 is old software or a tool. Behind
a CDN or another proxy that ends TLS, the handshake tempeh sees is the
proxy's, and tempeh takes the client's JA4 only from the proxy's header
(`ja4_header`).

The hello's `supported_groups` say which key exchanges a client can do,
and the handshake which one it got: `tls.group`, with `tls.pq` and
`tls.pq_offered` for post-quantum. [Post-quantum TLS](post-quantum.md)
has the details.

### Cipher suites

A cipher suite is one way to secure a connection: how both sides agree on a
key, how the server proves who it is, what encrypts and what checks. The
client lists every one it can, best first, and the server picks one. Its
name says each part, `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`:

| Part | What it is |
| --- | --- |
| `ECDHE` | the key exchange: ECDHE and DHE agree a new key each connection, so a key stolen later opens no recorded one (forward secrecy); RSA, ECDH and DH do not |
| `RSA` | how the server proves itself: an RSA, ECDSA or DSS certificate; `anon` not at all |
| `AES_128_GCM` | the encryption: GCM, CCM and ChaCha20-Poly1305 encrypt and check in one; CBC is checked by a separate HMAC |
| `SHA256` | the hash; `SHA` is SHA-1 |

TLS 1.3 suites, such as `TLS_AES_128_GCM_SHA256`, name only the encryption
and the hash: the key and the proof are agreed apart. tempeh marks weak
what is broken or obsolete: RC4, DES and 3DES, RC2 and IDEA, export grade,
no encryption (`NULL`) and no authentication (`anon`). A current browser
offers about fifteen suites, all modern; old ones in the list are old
software, or a tool that offers everything to see what the server takes.

**On the dashboard.** A decision's trace shows the hello: version, ALPN,
server name, how many cipher suites and GREASE, the JA4 in its parts
(each part a search for the decisions that share it), and the cipher suites
by name, the weak ones in view and marked. A JA4 or a cipher suite opens
what that one says, and the way to its decisions; the ? of a list says what
a JA4 or a cipher suite is, as this page does.
The quick rule from a decision takes the cipher suite hash, TLS 1.2 or
older, no server name, no ALPN, and weak cipher suites offered. The
overview's *TLS* panel counts the versions, first protocols, cipher suites
offered and both hashes; the search finds `cipher:0005`,
`cipher:TLS_RSA_WITH_RC4_128_SHA`, `ja4:*_8daaf6152771_*` or `ja4:t12*`.
`tempeh ctl why` lists the cipher suites too, and log shipping sends
`ja4_r` and `alpn`.

## Headers a browser always sends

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
- **For WebSockets** only `br` counts: browsers open them without the others.

## The HTTP/2 stack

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

## The HTTP/1.1 stack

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

## Waiting when asked

A 429 or 503 with `Retry-After`, from the upstream or from tempeh, asks the
client to wait. `client.early_retries_1m` counts its requests in the last
minute that came before the wait was over (up to an hour).

`ignores-retry-after` scores 30 from more than 10, for verified crawlers
too: some of them ignore 429. People reloading a page now and then stay far
below that.

## The TCP stack and the round trips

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


## Sent by a Cloudflare Worker

A Cloudflare Worker can fetch any site, and its requests leave from
Cloudflare's addresses (AS13335): a free proxy that rotates through a
large, trusted network, used for scraping and for spreading a brute force
over many addresses. Cloudflare marks every request a Worker sends with the
`CF-Worker` header, the zone the Worker belongs to, and the Worker cannot
drop it. This holds whether tempeh is behind Cloudflare or not.

`cloudflare-worker-relay` adds 30 points to such a request, in shadow
mode, and leaves out a Worker of the request's own site: one whose zone is
the host or a parent of it, as `example.com` is of `shop.example.com`. A
decision's trace names the zone. A client can send the header itself, but
it only raises its own score.

```yaml
- id: cloudflare-worker-relay-challenge
  title: Challenge what Cloudflare Workers send to the login
  when: >
    "cf-worker" in req.headers && req.route == "/login"
  action: challenge
```
