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

`cloudflare` stands for the ranges Cloudflare publishes for its proxies
(`cloudflare.com/ips`), IPv4 and IPv6. They are built into tempeh and come
up to date with its releases; tempeh does not fetch them at run time,
because whoever could change that list could set `X-Forwarded-For`. Add
your own addresses next to the name: `[cloudflare, 10.0.0.0/8]`.

What the CDN's connection carries is the CDN's: its TLS handshake, TCP
stack and HTTP/2 settings. The checks on those stay quiet for such
requests, and JA4 is there only if the CDN passes one on (`ja4_header`).

## Prove it is your account

Cloudflare's ranges are every Cloudflare customer's. Another account can
point a name of its own at your address, and a Worker can open a
connection to it from those ranges with any `X-Forwarded-For`, country or
JA4 header. tempeh would take that client as the visitor: ban someone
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

tempeh takes the header off before the upstream and never keeps it: the
decisions, logs and shared links do not show it. The file holds one
secret a line, two while you change over: add the new one, restart, change
the Transform Rule, then remove the old one.

| `require` | A request from Cloudflare's ranges without the proof |
|---|---|
| `false` | is taken as before, and counted: **system → status** says how many came with the proof, without it, or with a wrong one |
| `true` | is not taken as Cloudflare's: its client is the Cloudflare address it came from, its country and JA4 headers are ignored, `req.proxy` is empty, and `origin_lock` refuses it |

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
Cloudflare's ranges alone are trusted.

Cloudflare's *Authenticated Origin Pulls* with a certificate of your own
zone, or a tunnel, prove the same at the connection. The shared
Cloudflare certificate does not: every zone has it.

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
named proxy's ranges: anyone can open a TCP connection from Cloudflare's
addresses (a Worker's socket) and would name the client.

## In the rules

`req.proxy` says which proxy a request came through: `"cloudflare"`,
also when a proxy of your own passed it on from there, `"trusted"` for
another address of `trusted_proxies`, or `""` for one that came straight to
tempeh or whose required proof was not there. Cloudflare vouches for one hop:
an address of its ranges further left in `X-Forwarded-For` (a Worker, a
WARP user) is the client, not another Cloudflare hop. `req.proxy_proof` says what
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
