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
yours: another Cloudflare account can point a name of its own at your
address, and its requests come from the same ranges. Cloudflare's
*Authenticated Origin Pulls* (a client certificate on its connection to
the origin) or a tunnel tell your zone's requests apart; a firewall that
lets only the CDN's addresses reach the port keeps everyone else away from
the host altogether. The lock is for when those are not in your hands, and
for the hosts on the same address that are not behind the CDN.

The PROXY protocol (`listen.proxy_protocol`) is taken only from an address
listed in `trusted_proxies`, never from a named proxy's ranges: anyone can
open a TCP connection from Cloudflare's addresses (a Worker's socket) and
would name the client.

## In the rules

`req.proxy` says which proxy a request came through: `"cloudflare"`,
`"trusted"` for another address of `trusted_proxies`, or `""` for one that
came straight to tempeh. Routes can ask for it too. A rule that only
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
