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

`./setup.sh` asks for the CDN and writes all of this page's settings for
it ([below](#with-setupsh)).

`cloudflare` stands for the ranges Cloudflare publishes for its proxies,
IPv4 and IPv6. tempeh knows these CDNs by name:

| Name | Its ranges |
|---|---|
| `cloudflare` | `cloudflare.com/ips` |
| `cloudfront` | AWS's `ip-ranges.json`, service `CLOUDFRONT_ORIGIN_FACING`: the addresses CloudFront reaches origins from |
| `fastly` | `api.fastly.com/public-ip-list` |
| `bunny` | `api.bunny.net/system/edgeserverlist`, single addresses |

The ranges are built into tempeh and come up to date with its releases
(`scripts/cdnranges.go` fetches and checks them). Add your own addresses
next to a name: `[cloudflare, 10.0.0.0/8]`. The list of a CDN whose
[proof](#prove-it-is-your-account) is required is also refreshed while
tempeh runs ([below](#lists-at-run-time)). Without a required proof
tempeh fetches no list at run time: whoever could change one could then
set `X-Forwarded-For`.

Akamai publishes no list for every customer; its Site Shield maps are
your own. List those addresses: they are trusted like a proxy of yours,
without a proof.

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
| Bunny | an Edge Rule with the action *Set Request Header*, for all requests |

Name a header of your own, spelled with `-` (Bunny drops a name with
`_`). The CDNs' own (`CF-`, `CloudFront-`, `X-Amz-`, `X-Edge-`,
`Fastly-`, `CDN-`) are refused as the config loads.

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

`require` holds only once a worker has seen the proof. A zone without
the Transform Rule yet would otherwise make every visitor a Cloudflare
address, all of them sharing its limits. Until then a request without
the proof is taken, and the status says *required once seen*. One with a
wrong proof is never taken, seen or not: a CDN not set up yet sends none,
so a wrong one is another secret or a guess. Such requests count as
*wrong* in the status: a host with a secret other than the CDN's sees
nothing else.

A worker sees the proof on any of its listeners: the sites it protects,
the dashboard or the MCP listener behind Cloudflare. tempeh keeps that it
saw it, with its header, in `proofs-seen.json` next to the bans, or in
Redis with `cluster.redis`. From then on `require` holds from the start,
after a restart and on every worker (with Redis, on every host), and the
status says *seen since*.
Without that, every restart would take the CDN's word without the proof
again until the first proven request, and on a quiet site another
customer of the CDN could name any client meanwhile. A proof kept under
another header does not count: after you change `header`, it holds once
the new one is seen. One CDN keeps one record, so give it the same
`header` on every host: hosts with headers of their own take turns
keeping theirs, and one restarted meanwhile waits for a proof again.

Setting up a CDN zone anew that does not send the proof yet, forget it:

```sh
tempeh ctl proof forget cloudflare   # DELETE /v1/proxy_proof/cloudflare/seen, an admin's
```

Every worker takes the CDN's word without the proof again, until one sees
it. Meanwhile bans no person made [come off the CDN's
list](blocking-at-the-cdn.md#bans-without-a-proof), if you use
`edge_push`. The audit log names who forgot it. Proven requests through another
zone of the same CDN keep it, as a worker holds the proof per CDN.

A request without the proof keeps the Cloudflare address as its client,
and tempeh never bans a proxy's address on its own (no repeat-offender or
kernel ban): your visitors come from it too. Such senders meet the limits,
the rules and `origin_lock`.

Without `proxy_proof`, tempeh warns at the start and in the status that
the CDN's ranges alone are trusted.

Cloudflare's *Authenticated Origin Pulls* with a certificate of your own
zone, or a tunnel, prove the same at the connection. The shared
Cloudflare certificate does not: every zone has it.

### Bunny's servers

Bunny lists each of its servers by address, and adds servers as it
grows. A request with Bunny's proof from an address its list does not
know yet is no one's: the secret alone would let whoever holds it name
any client from a server of their own. With the proof required, such a
request has tempeh fetch Bunny's list early, at most once in ten minutes,
and a new server counts as soon as the list holds it. Until then its
visitors show as its address. Bunny sets `X-Forwarded-For` to the visitor alone,
over HTTP as well, so it needs no `client_header`.

```yaml
trusted_proxies: [bunny]
proxy_proof:
  bunny:
    header: X-Origin-Proof
    secret_file: /run/secrets/bunny-proof
    require: true
```

## Several CDNs

Each CDN named in `trusted_proxies` has its own proof, and what one sets
itself counts only from it. A header of Cloudflare's (any `CF-`, such as
`CF-IPCountry` or `CF-Connecting-IP`), CloudFront's (`CloudFront-`,
`X-Amz-Cf-`), Fastly's (`Fastly-`) or Bunny's (`CDN-`, but `CDN-Loop`,
which every CDN may set) that came through another CDN is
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

## Lists at run time

A CDN adds servers between tempeh's releases. For a CDN whose proof is
required (`require: true`), each worker fetches its list at the start and
then about once a day, and adds what it finds to the ranges built in:

```yaml
proxy_lists:
  refresh: 24h                    # at least 1h; each worker a little apart
  cache: /data/cdn-ranges.json    # the last good lists, for a restart
```

Only such a CDN's list is fetched, because a list forged on its way would
add addresses: without the secret they name no client. A list is taken
only over HTTPS, from the CDN's own host, and only as tempeh would build
it in. It is refused when it holds a private or reserved range, one wider
than an IPv4 /12 or an IPv6 /24, an address of another CDN, in one
refresh fewer than half the ranges of the last list or of those built
in (the shorter) or more than twice those of the longer, or more than
four times the ranges built in (and 100). It
is also bounded by the addresses it covers, per IPv4 and IPv6: no range
more than two bits wider than the CDN's widest built-in one, and no
more than four times the addresses built in, plus a /16 or a /32. So
Bunny, built in as single addresses, gets no range wider than a /30 or
a /126. The last good list then stays, and the built-in ranges are never
taken away. A list forged or cut short once cannot keep the CDN's own
out: measured against those built in too, the real one is taken again.

An address known from a fetched list only names the client with the
proof, also before a worker has seen it. An address of your own in
`trusted_proxies` stays yours, whatever a list says. Otherwise a fetched
address is trusted as a built-in one is: tempeh never bans it on its own,
and neither reports it nor lets an MCP client ban it. Whoever could forge
a list could so keep their own addresses from those bans, though not from
the limits, the rules or `origin_lock`; the lists come over HTTPS from
the CDNs' own hosts for that reason.

**System → status** shows each list: ranges built in, fetched, when, and
why the last download was not taken; so does `tempeh ctl status`. The
cache is written by tempeh and read at the start with the same checks.
`proxy_lists`, like `trusted_proxies`, is set only in the file: a restore
leaves it as the file has it.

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
| set | only in tempeh.yaml, by hand; a [restore](backup-and-restore.md#putting-sections-back) does not change it |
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

## With setup.sh

`./setup.sh` asks whether a CDN is in front, and which. For Cloudflare it
asks the SSL/TLS mode of your sites, which decides how Cloudflare reaches
tempeh:

| Cloudflare's mode | tempeh |
|---|---|
| Off, Flexible | plain HTTP; the proof crosses the internet readable |
| Full | HTTPS, its self-signed certificate will do |
| Full (strict), Strict (SSL-Only Origin Pull) | HTTPS with a valid certificate: Let's Encrypt's, or a Cloudflare Origin CA certificate |

For the other CDNs it asks the same in their words. For a CDN tempeh
knows by name it makes a secret in `config/cdn-proof` (readable by tempeh
and your group, kept when you run it again) and writes `proxy_proof` with
`require: true`, `proxy_lists` and, if you want, `origin_lock: ["*"]`.
Fastly gets its `client_header`, and its next steps show the VCL. At the
end it says where to set the header in the CDN; the secret itself is not
printed: `cat config/cdn-proof`.

With a proxy of your own between the CDN and tempeh, it asks for that
proxy's addresses and sets no `origin_lock`: what your proxy passes on
counts as passed on by it, so let only the CDN's addresses reach it.

For Cloudflare, Fastly and CloudFront it also asks whether banned addresses
shall be [refused there](blocking-at-the-cdn.md#blocking-at-the-cdn). With the ids
and an API token it writes `edge_push` as a dry run, and the token into
`config/cloudflare-lists` or `config/fastly-acl`. For CloudFront these are the
ARNs of AWS WAF's IP sets and an access key, in `config/aws-waf`. If you answer no when it is run
again, it sets `mode: off` and leaves the rest, so that tempeh takes its bans
off the list. It does the same when you change to another CDN while bans are
still on the first one's list: run it again once they are gone.

Workers on several hosts need the one secret the CDN sets: on the first
host setup.sh makes it, and on every other it asks for it (paste
`config/cdn-proof` of the first host). A host with a secret of its own
sees only wrong proofs and takes none of the CDN's requests as passed
on by it: `origin_lock` refuses them, and without it all its visitors
are the CDN's addresses, sharing their limits. Check the status on
every host. Its answers for addresses take
addresses only: a CDN's name typed as *another* CDN would trust its
ranges without the proof. `config/` stays out of the image's build
(`.dockerignore`).

## In the rules

`req.proxy` says which proxy a request came through: `"cloudflare"`,
`"cloudfront"`, `"fastly"` or `"bunny"`, also when a proxy of your own passed it on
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
