# Client signals

Rotating through residential addresses makes every address look new, and
copying a browser's User-Agent costs a scraper one line. Some things it
doesn't change as easily: the headers a browser always sends, its HTTP/2
stack, its own operating system's TCP stack, the round trip to where it
really is, and whether it waits when asked to. tempeh measures them and
leaves the verdict to rules.

| Signal | Fields | Default rule |
|---|---|---|
| [Headers a browser always sends](#headers-a-browser-always-sends) | `client.browser_gaps` | `browser-headers-missing` (20), `browser-headers-missing-several` (another 20) |
| [The HTTP/2 stack](#the-http2-stack) | `h2.*`, `client.ua_h2_mismatch` | `ua-h2-mismatch` (20, shadow) |
| [The HTTP/1.1 stack](#the-http11-stack) | `h1.*` | `browser-host-not-first` (20, shadow) |
| [Waiting when asked](#waiting-when-asked) | `client.early_retries_1m` | `ignores-retry-after` (30) |
| [The TCP SYN](#the-tcp-stack-and-the-round-trips) | `tcp.*`, `client.ua_os_mismatch` | `ua-os-mismatch` (20, shadow) |
| [The round trips](#the-tcp-stack-and-the-round-trips) | `tcp.rtt_ms`, `tls.rtt_ms`, `client.rtt_gap_ms` | `relayed-connection` (20, shadow) |

Rules in shadow mode only record what they would do: watch `tempeh ctl
events -action shadow` before you enforce them.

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

