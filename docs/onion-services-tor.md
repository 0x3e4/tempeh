# Onion services (Tor)

tempeh can guard a site served as an onion service. tor runs beside tempeh
and passes every visitor to `listen.onion`, saying which circuit each
connection came through. No visitor has an address, but each circuit
becomes a client of its own, with its own counts, reputation, rate limits,
bans and challenges.

**1. tor.** Add the service to `torrc`. `HiddenServiceExportCircuitID` is what
names the circuit. The other lines are tor's own defences, which hold
before a connection reaches tempeh:

```
HiddenServiceDir /var/lib/tor/site/
HiddenServicePort 80 127.0.0.1:8090
HiddenServiceExportCircuitID haproxy
# tor's defences (tor 0.4.8 or later for the proof of work)
HiddenServicePoWDefensesEnabled 1
HiddenServiceEnableIntroDoSDefense 1
HiddenServiceMaxStreams 20
HiddenServiceMaxStreamsCloseCircuit 1
```

**2. tempeh.** Give it the port tor points to:

```yaml
listen:
  onion: 127.0.0.1:8090   # plain HTTP; the onion service is the encryption
```

`listen.onion` is an address and a port of its own, not `listen.http`'s or
`listen.https`'s, and is read at startup. If `hosts` is set, add the name in
`HiddenServiceDir/hostname` to it.

In Compose, run tor beside tempeh (tempeh's image does not contain it). With
`network_mode: service:tempeh`, tor's `127.0.0.1:8090` is tempeh's port.

`listen.onion` needs no `trusted_proxies` entry and no
`listen.proxy_protocol`: it takes a PROXY header from whoever connects, as
long as the header names a circuit.

## What tempeh makes of an onion visitor

| | For a visitor of the onion service |
|---|---|
| Its address | its circuit: `fc00:dead:beef:4dad::` plus tor's 32-bit circuit id. Events, the dashboard, bans and `ctl` use it like any address. |
| Counts, reputation, rate limits | per circuit. The /64, the unit of an IPv6 client elsewhere, holds every visitor. |
| Bans | an operator's ban of a circuit holds for that circuit. A circuit earns no [repeat offender's](how-a-decision-is-made.md#repeat-offenders) ban (see below). |
| A solved challenge | clears its circuit only. Every Tor Browser sends the same User-Agent, so a clearance per /64 would clear them all. |
| `client.onion` | `true` |
| `client.country` | `T1`, Cloudflare's code for Tor: one rule covers Tor through Cloudflare and onion visitors |
| Network (`client.asn`, `client.hosting`, `client.feeds`, `client.lookups`, `client.net_*`) | none. No list knows a circuit, the circuits share no network anyone was given, and no service is asked about one. |
| TCP SYN and round trips (`tcp.*`, `tls.rtt_ms`) | none: the connection is tor's. The visitor's HTTP/1.1 header order (`h1.*`) is read, since tor passes it on unchanged. |
| The kernel | never. nftables sees tor's packets, not circuits: no escalation, and `kernel.include_bans` leaves a circuit's ban out. |
| `X-Forwarded-For` from a visitor | ignored, even when a range of `trusted_proxies` holds the circuit (`fc00::/7` for a container network) |
| An MCP endpoint's `clients` | a circuit matches only an entry that names circuits (inside `fc00:dead:beef:4dad::/96`), never `fc00::/7` or a wider range |
| Your own rules on the address | `cidr("fc00::/7").containsIP(...)` in a policy, or `\|cidr` in Sigma, matches circuits too: add `!client.onion` where the range means your own network |

Why no repeat offender's ban: a circuit's reputation blocks it while it
lasts, a new circuit costs nothing, and bans of circuits would let anyone
fill the ban list.

## What onion services cannot do

**A new circuit is a new client.** Tor Browser makes one with *New Tor
circuit for this site*, and a script can make one for every connection. A
ban or a bad reputation costs such a client a new circuit and a new
challenge, no more.

Floods are a job for tor's defences first: the proof of work before a
circuit is built, the limits on introductions, and the cap on streams per
circuit. Swarms still see a scraper's circuits together on the host
(`swarm.*`): they look alike.

**Rules about countries.** `client.country == "T1"` matches onion visitors,
so the `tor-exit` example in [Countries](countries-geoip.md#countries-geoip) would score them
too: add `&& !client.onion` there. A rule that only lets some countries in
keeps them out unless it adds `|| client.onion`.

**HTTPS on the onion address.** The onion service already encrypts and
authenticates the connection end to end, and `listen.onion` speaks plain
HTTP. A certificate for a `.onion` name is not served there.

## Point Tor Browser to it

Your clear-web site can tell Tor Browser that it has an onion service:
the `Onion-Location` header names the same page there, and Tor Browser
offers to switch. A Tor user then comes through the onion service, not
through an exit node that many others share and many lists know, so
rules on Tor exits and their reputation no longer weigh on them.

```yaml
onion_location:
  shop.example.com: pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion
```

The key is the host on the clear web, by its name (an onion service is
one site, so no `*.domain`); the value is the name in
`HiddenServiceDir/hostname`, a v3 name of 56 letters. tempeh sends
`http://` before it, since `listen.onion` speaks plain HTTP; write
`https://` before the name if your onion service serves HTTPS elsewhere.
Applied on reload.

| | |
|---|---|
| Which answers | HTML (`text/html`) over HTTPS, the upstream's and tempeh's own: the challenge, the blocked page, an error page |
| The page | the same path and query on the onion service |
| Not | over plain HTTP (Tor Browser heeds it over HTTPS only), on what came through the onion service already, nor when the upstream sends `Onion-Location` itself (its own wins) |

If `hosts` is set, add the onion name to it too: tempeh logs a warning
when `onion_location` names one it does not serve.

## When tor is set up wrong

tempeh closes every connection to `listen.onion` without a PROXY header
naming a circuit. That happens when tor runs without
`HiddenServiceExportCircuitID haproxy`, or when anyone else reaches the
port: whoever does can pose as a circuit at most, which earns nothing.

tempeh logs such a connection at most once a minute (*onion connection
closed*) and counts every one in `tempeh_onion_refused_total`.

---

