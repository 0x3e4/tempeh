# Behind a CDN

A CDN such as Cloudflare in front of tempeh ends the visitor's TLS
connection and opens its own to tempeh. tempeh then has to know the CDN's
addresses: only from those does it take the visitor's address
(`X-Forwarded-For`) and, if you want, its country.

```yaml
trusted_proxies: [cloudflare]        # Cloudflare's published ranges, built in
geoip: {header: CF-IPCountry}        # optional: Cloudflare's country
origin_lock: ["*"]                   # every host only through Cloudflare
```

`cloudflare` stands for the ranges Cloudflare publishes for its proxies,
IPv4 and IPv6. tempeh knows these CDNs by name:

| Name | Its ranges |
|---|---|
| `cloudflare` | `cloudflare.com/ips` |
| `cloudfront` | AWS's `ip-ranges.json`, service `CLOUDFRONT_ORIGIN_FACING`: the addresses CloudFront reaches origins from |
| `fastly` | `api.fastly.com/public-ip-list` |

The ranges are built into tempeh and come up to date with its releases
(`scripts/cdnranges.go` fetches and checks them). tempeh does not fetch
them at run time, because whoever could change a list could set
`X-Forwarded-For`. Add your own addresses next to a name:
`[cloudflare, 10.0.0.0/8]`.

Akamai publishes no list for every customer; its Site Shield maps are
your own. List those addresses: they are trusted like a proxy of yours,
without a proof. Bunny's edge list changes too often to be built in; list
its addresses the same way for now.

What the CDN's connection carries is the CDN's: its TLS handshake, TCP
stack and HTTP/2 settings. The checks on those stay quiet for such
requests, and JA4 is there only if the CDN passes one on (`ja4_header`).

## Prove it is your account

A CDN's ranges are every customer's of it. Another Cloudflare account can
point a name of its own at your address, and a Worker can open a
connection to it from those ranges with any `X-Forwarded-For`, country or
JA4 header; another CloudFront distribution or Fastly service can use
your address as its origin. tempeh would take that client as the visitor: ban someone
else, let a sender past its own bans, or pass an address an *always allow*
rule lets through.

`proxy_proof` closes that. Your zone sets a header with a secret on every
request it passes to you, and tempeh takes the CDN's word only with it:

```yaml
trusted_proxies: [cloudflare]
proxy_proof:
  cloudflare:
    header: X-Origin-Proof
    secret_file: /run/secrets/cdn-proof   # openssl rand -hex 32
    require: false                        # true once it is set up
```

In Cloudflare, add a Transform Rule (*Rules → Transform Rules → Modify
Request Header*) for all incoming requests that sets `X-Origin-Proof` to
the secret. Every visitor's request then carries it, without the visitor
knowing; nothing changes for them. A proxy of your own between Cloudflare
and tempeh (haproxy, nginx) passes it on as it is.

The other CDNs set the header the same way, each with a secret of its
own under its name in `proxy_proof`:

| CDN | Where the header is set |
|---|---|
| CloudFront | the origin's settings, *Add custom header* |
| Fastly | a VCL snippet in `vcl_recv`, with the visitor's address (below) |

Name a header of your own. The CDNs' own (`CF-`, `CloudFront-`,
`X-Amz-`, `X-Edge-`, `Fastly-`) are refused as the config loads.

### The visitor's address from Fastly

Fastly adds the visitor to `X-Forwarded-For` only when the visitor came
over TLS. Over plain HTTP it passes on what the visitor wrote there, and
with shielding it writes its edge's address after the visitor's. Both
would name the wrong client, so for `fastly` tempeh reads the visitor
from a header of your own, `client_header`, which Fastly sets on the
first of its nodes a request passes:

```yaml
trusted_proxies: [fastly]
proxy_proof:
  fastly:
    header: X-Origin-Proof
    secret_file: /run/secrets/fastly-proof
    client_header: X-Client-Address
```

```vcl
sub vcl_recv {
  if (fastly.ff.visits_this_service == 0 && req.restarts == 0) {
    set req.http.X-Client-Address = client.ip;
  }
  set req.http.X-Origin-Proof = "…";
}
```

The header holds the address alone. Without it, with two, or with
anything else, the client is the Fastly address the request came from.
It goes on to the upstream only through Fastly, and never spelled with
`_` (`X_Client_Address`), which a visitor could add past the VCL.
`client_header` works for the other CDNs too (`CF-Connecting-IP` for
Cloudflare); there it is optional, as they append the visitor to
`X-Forwarded-For` over HTTP as well. `CloudFront-Viewer-Address` is
refused: it carries the port too. The CDN's word is final: a proxy of
yours in front of the CDN is the client then, not its visitor.

tempeh takes the header off before the upstream and never keeps it: the
decisions, logs and shared links do not show it. The file holds one
secret a line, two while you change over: add the new one, restart, change
the Transform Rule, then remove the old one.

| `require` | A request from the CDN's ranges without the proof |
|---|---|
| `false` | is taken as before, and counted: **system → status** says how many came with the proof, without it, or with a wrong one |
| `true` | is not taken as the CDN's: its client is the CDN address it came from, its country and JA4 headers are ignored, `req.proxy` is empty, and `origin_lock` refuses it |

`require` holds only once a worker has seen the proof since it started. A
zone without the Transform Rule yet would otherwise make every visitor a
Cloudflare address, all of them sharing its limits. Until then the
request is taken, and the status says *required once seen*.

`require` holds once a worker has seen the proof on any of its listeners:
the sites it protects, the dashboard or the MCP listener behind Cloudflare.

A request without the proof keeps the Cloudflare address as its client,
and tempeh never bans a proxy's address on its own (no repeat-offender or
kernel ban): your visitors come from it too. Such senders meet the limits,
the rules and `origin_lock`.

Without `proxy_proof`, tempeh warns at the start and in the status that
the CDN's ranges alone are trusted.

Cloudflare's *Authenticated Origin Pulls* with a certificate of your own
zone, or a tunnel, prove the same at the connection. The shared
Cloudflare certificate does not: every zone has it.

## Several CDNs

Each CDN named in `trusted_proxies` has its own proof, and what one sets
itself counts only from it. A header of Cloudflare's (any `CF-`, such as
`CF-IPCountry` or `CF-Connecting-IP`), CloudFront's (`CloudFront-`,
`X-Amz-Cf-`) or Fastly's (`Fastly-`) that came through another CDN is
what the client wrote: `geoip.header` and `ja4_header` do not read it,
and it does not reach the upstream. Behind a proxy of your own or a
tunnel alone, with no CDN address in between, they count as before.

Headers that tell an app the client or the URL (`True-Client-IP`,
`X-Client-IP`, `X-Original-URL`, `Fastly-Client-IP`, which Fastly keeps
as a visitor wrote it) do not reach the upstream through a CDN either.
Only those the CDN sets itself go on: `CF-Connecting-IP`,
`CF-Connecting-IPv6` and `CF-IPCountry` from Cloudflare,
`CloudFront-Viewer-Address` and `CloudFront-Viewer-Country` from
CloudFront, and a CDN's `client_header`. The upstream has the client in
`X-Forwarded-For` and `X-Real-IP` from tempeh; where it reads
`True-Client-IP` (Cloudflare Enterprise sets one), have tempeh send it
([`network.true_client_ip`](network.md#what-the-upstream-is-told)).

A proxy of your own between the CDN and tempeh keeps its
`X-Forwarded-Port`, `-Prefix`, `-Server` and `-Ssl` (Traefik's
StripPrefix, a load balancer's port); have it set or clear them, or a
visitor's own would reach an app that builds links from them. An
`X-Client-IP` or `X-Original-URL` it sets does not go on with a CDN in
front: tempeh cannot tell it from one the visitor wrote and the CDN
passed on.

With [auth requests](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy)
your proxy passes the request on, and tempeh takes nothing out of it:
have the proxy drop these itself.

`geoip.header` and `ja4_header` name one header each. With two CDNs in
front, either name a CDN's own header, which the other one's requests
then go without, or have both set a header of your own, such as
`X-Country`. A CDN that does not set it passes on what the client wrote.

Each CDN vouches for one hop in `X-Forwarded-For`: an address of its
ranges further left is a client of it, such as another customer's Fastly
Compute service, never a node passing a request on. Fastly with
shielding writes two of its nodes there, which is why it needs
`client_header`. Where CloudFront's Origin Shield or another CDN's tiers
do the same, set `client_header` for it too (`CloudFront-Viewer-Address`
carries a port: have a CloudFront Function set a header of your own to
`event.viewer.ip`); a decision's details show what came through.

## Lock the origin

A CDN protects a site only while the site is reached through it. Its
address is not hard to find: certificate transparency logs name every
host a certificate was issued for, and scanners try them against the whole
IPv4 space. A request sent there goes past the CDN's own rules, caches and
limits.

`origin_lock` names the hosts that are only to be reached through a proxy
of `trusted_proxies`. A request for one of them that comes straight to
tempeh gets `403` before any rule runs, with the reason `origin lock: this
host is reached only through its proxy, and this came straight to tempeh`.
Patterns are those of [`hosts`](behind-your-reverse-proxy.md#which-names-tempeh-serves):
a name, an address, or `*.example.com`; `"*"` locks every host.

Lock every name that leads to the site. A request round the CDN can ask
for any name: one that is not locked but goes to the same upstream (a
subdomain under `*.example.com` in `hosts`) takes it there. That is why a
lock on some hosts needs `hosts` set, so that names not listed get 421;
with everything behind the CDN, `origin_lock: ["*"]` is simplest.

| | |
| --- | --- |
| held against the client | no: a range of the CDN's missing from `trusted_proxies` would ban the CDN itself |
| a bypass | does not lift it |
| a reload | takes it up; with `trusted_proxies` changed too, it waits for the restart |
| without `trusted_proxies` | refused as the config loads |
| some hosts locked, no `hosts` | refused as the config loads: lock `"*"` or list the hosts |
| asked by a reverse proxy ([auth](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy)) | judged by the hop before that proxy: the address it puts last in `X-Forwarded-For` |

A monitor or health check that asks for a locked host by name, from
outside the CDN, is refused as well. Let it ask the admin API's
`/healthz`, or a host that is not locked.

The lock knows the CDN by its addresses, and those are the CDN's, not
yours: another Cloudflare account's requests come from the same ranges.
With [`proxy_proof`](#prove-it-is-your-account) required, the lock refuses
those too. A firewall that lets only the CDN's addresses reach the port
keeps everyone else away from the host altogether, but not the CDN's
other customers.

The PROXY protocol (`listen.proxy_protocol`) and the questions of a reverse
proxy ([auth](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy))
are taken only from an address listed in `trusted_proxies`, never from a
named proxy's ranges: anyone can open a TCP connection from a CDN's
addresses (a Cloudflare Worker's socket) and would name the client.

## In the rules

`req.proxy` says which proxy a request came through: `"cloudflare"`,
`"cloudfront"` or `"fastly"`, also when a proxy of your own passed it on
from there, `"trusted"` for another address of `trusted_proxies`, or `""`
for one that came straight to tempeh or whose required proof was not
there. A CDN vouches for one hop: an address of its ranges further left
in `X-Forwarded-For` (a Cloudflare Worker, a WARP user) is the client,
not another hop of it. `req.proxy_proof` says what
the proof said: `"ok"`, `"missing"` or `"wrong"`, `""` without
`proxy_proof`. Routes can ask for both. A rule that only
watches what comes round the CDN, rather than refusing it:

```yaml
rules:
  - id: round-the-cdn
    title: Came straight to tempeh, not through Cloudflare
    when: req.proxy == "" && req.host_normalized.endsWith(".example.com")
    score: 30
```

A decision's details on the dashboard say what it came through, and the
search finds it as `proxy:cloudflare`.
