# Post-quantum TLS

TLS agrees a key with each client before anything else is sent, and that
key exchange is what a quantum computer would break: someone who records
the traffic now could read it once such a machine exists. A post-quantum
key exchange holds against that. The cipher that encrypts the traffic
afterwards (AES, ChaCha20) is not the weak part.

The standard one is ML-KEM (FIPS 203). Browsers and TLS libraries offer it
as a hybrid with a classical curve, `X25519MLKEM768`, so the key holds as
long as either half does. Chrome, Edge and Firefox have offered it since
2024, Safari since iOS and macOS 26, Go since 1.24 and OpenSSL since 3.5.

## What tempeh offers

Where tempeh ends TLS itself, it offers `X25519MLKEM768`,
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024` before the classical curves,
over HTTPS and HTTP/3, with nothing to turn on: Go's TLS does by default.
A client that offers one of them gets it; one that does not gets `x25519`
or a NIST curve as before.

Behind a CDN or another proxy that ends TLS, the client's key exchange is
the proxy's business, and tempeh does not see it. Cloudflare offers
post-quantum key exchange to browsers on its own.

## tempeh's own connections

tempeh opens TLS connections of its own too, and the same holds: Go's TLS
offers the post-quantum groups first, and the other side decides whether
it can. The *status* page lists each connection that carries data, under
*Connections tempeh makes*, with how its latest handshake went:

| Kind | What goes over it |
| --- | --- |
| upstream | the requests tempeh lets through, to each `https` upstream address |
| Redis | the state the workers share (`rediss://`) |
| sign-in (OIDC) | the dashboard's sign-in with your identity provider |
| log shipping | decisions and the audit trail (`logging.outputs` over `tls` or `https`) |
| older decisions | what `events.history` reads back from the log system |
| lookup | client addresses asked of GreyNoise, AbuseIPDB and the other lookups |
| AbuseIPDB reports | the attacks reported |
| alerts | what goes to Apprise |
| bans at the CDN | the list `edge_push` keeps at Cloudflare, Fastly or AWS WAF |

A classical one is marked: its traffic could be recorded now and read
later. Mostly the fix is on the other side: a newer nginx or HAProxy
built against OpenSSL 3.5, Redis or Valkey with OpenSSL 3.5, a log
system behind such a proxy. Public services behind Cloudflare or Google
agree to post-quantum already.

A TLS 1.2 connection shows no group: TLS 1.2 has no post-quantum key
exchange, and tempeh notes the handshake before its key exchange is
agreed. Connections without TLS (`http://` upstreams, `redis://`, syslog
over UDP) are not listed; they are readable today. Downloads of public
data (address lists, Sigma rules, GeoIP databases) carry nothing of yours
and are left out. Each worker lists its own connections, since the start,
at most 64.

Prometheus has the same as `tempeh_tls_link_post_quantum{kind, target}`,
1 or 0, to alert on a link that falls back to classical:

```yaml
- alert: TempehClassicalTLS
  expr: tempeh_tls_link_post_quantum == 0
  for: 1h
```

The targets are host names and ports, never a password or path; with
`admin.metrics_auth` off, whoever reaches `/metrics` sees them, the Redis
and log system's addresses among them.

## Requiring it

For a host whose traffic must not be read later, tempeh can refuse every
client that cannot agree a post-quantum key exchange:

```yaml
tls:
  require_post_quantum: [vault.example.com, "*.internal.example.com"]
```

A client of such a name gets TLS 1.3 with an ML-KEM group or nothing,
over HTTPS and HTTP/3. The handshake decides, before the client sends a
request, so not even the request of a classical client crosses the wire:
it gets a TLS alert (`handshake_failure`, or `protocol_version` for TLS
1.2) and the browser an error page of its own, not tempeh's. A name the
list does not cover takes classical clients as before; `"*"` covers every
name and a connection without one. A reload takes up the list; one that
fails keeps the old list, as it keeps the rest.

A browser can also reuse a connection it made for another name on the
same certificate for this one. tempeh checks the request too: one that
came over a classical connection gets a 421, which makes the browser
open a connection of its own for the name. Its decision reason is
`post-quantum TLS required`, it counts as no attack and bans nobody.

The list needs `listen.https`, since tempeh ends no TLS without it, and
takes names only: an IP address fails the load. Plain HTTP on
`listen.http` is not covered, so send it to HTTPS and set HSTS for the
name.

That shuts out current browsers on old systems, curl and Python with an
OpenSSL before 3.5, most Java and most monitoring tools. Look at
`tls_pq_offered:false` for the host first: those are the clients it
would turn away. `/metrics` counts the handshakes refused for it as
`tempeh_tls_post_quantum_refused_total`. Behind a CDN the list applies to
the CDN's connection to tempeh, not the visitor's: require it there only
once the CDN connects to origins post-quantum.

The upstream side works the same way:

```yaml
upstream_post_quantum: require   # prefer is the default
routes:
  vault.example.com:
    upstream: "https://10.0.0.20"
    post_quantum: require        # for this route; empty takes upstream_post_quantum
```

With `require`, a connection to the upstream is TLS 1.3 with an ML-KEM
group or none: an upstream that cannot is answered as unreachable (502,
`upstream_error:tls`), its health check fails too, and the *status*
page's connection list shows why. It needs an `https://` upstream; a
plain `http://` one with `require` fails the load, and a route added on
the dashboard with one is not used (`route not used` in the log). A
route or backend
says `prefer` to keep a classical upstream under `require`. Routes and
backends take a changed value on reload, the main upstream at the
restart. On the dashboard, the routes and backends editors offer it
as *key exchange*, beside the certificate check.

## Seeing it

Each client request tempeh ended TLS for carries the group agreed and whether it
was post-quantum. tempeh reads the hello's `supported_groups` too, over
TCP and over HTTP/3, so it tells a client that could not from one that
could and was not given it. A post-quantum group agreed always counts as
offered.

| Where | What |
| --- | --- |
| [search](built-in-dashboard.md#searching-decisions) | `tls_group:X25519MLKEM768`, `tls_pq:false`, `tls_pq_offered:true` |
| [rules](policies-cel.md#policy-variables) | `tls.group`, `tls.pq`, `tls.pq_offered` |
| [statistics](built-in-dashboard.md#statistics) | the share post-quantum, on the security tab, and the groups as a top list |
| overview | the key exchanges in the TLS panel |
| [stats API](reporting-and-grafana.md#stats-as-json) | `tls_pq`, `tls_pq_offered`, `tls_classical` and the table `tls_groups` |
| [log shipping](log-shipping-syslog-gelf-loki.md#what-a-decision-record-holds) | `tls_group`, `tls_pq`, `tls_pq_offered` |

A request without TLS of tempeh's own (plain HTTP, or behind a proxy)
has none of these, nor has TLS 1.2 with RSA key exchange, which agrees no
group: `tls_pq:false` does not find it, and the share counts only requests
that had a key exchange. A rule reads `tls.pq` and `tls.pq_offered` only
together with `tls.group != ""`: behind a CDN that sends the JA4 in a
header, `tls.present` is true and the group empty.

`tls_pq_offered` without `tls_pq` should stay near zero. Go's TLS takes a
post-quantum group whenever the client lists one, before a classical
group it already sent a key share for, and asks for the share if it is
missing, so a client that lists ML-KEM must do it or the handshake fails.
A client that offered only the
Kyber drafts Chrome sent before ML-KEM was standard (`X25519Kyber768Draft00`)
counts as classical: no server agrees to those any more.

Most of what is classical is bots and scripts: curl, Python and older Go
and Java say hello with classical curves only. A rule can treat a browser
User-Agent without a post-quantum offer as one more sign of a script:

```yaml
- id: browser-without-pq
  title: Claims a current browser, offers no post-quantum key exchange
  when: >
    tls.group != "" && !tls.pq_offered && client.claims_browser
  score: 10
  mode: shadow
```

Leave it in shadow first: older browsers, some company proxies that end
TLS and a few embedded browsers offer no post-quantum group.

## What tempeh keeps secret itself

Apart from TLS, tempeh signs and encrypts a few things with keys of its
own. All of that is symmetric, where a quantum computer does much less
harm: the best known attack, Grover's search, halves a key's strength
instead of breaking it.

| What | How |
| --- | --- |
| dashboard sign-ins, challenge clearances, MCP consent | HMAC-SHA256 with a random key |
| pseudonyms of addresses, accounts and sessions | HMAC-SHA256 with a random key |
| MCP access and refresh tokens | 256 random bits, kept only as SHA-256 |
| [backup export](backup-and-restore.md) of secrets | AES-256-GCM, its key made from the passphrase with scrypt |
| TLS session tickets | Go's own: AES-128 and HMAC-SHA256, keys in memory, new each day |

The keys tempeh makes have 192 bits. Even with Grover's search that is
harder to find than an AES-128 key, which NIST counts as post-quantum at
its first level. A key or token you set yourself (`challenge.key_file`,
`TEMPEH_ADMIN_TOKEN`) is the weak spot: tempeh warns at the start when one
has fewer than 32 characters. Make one with `openssl rand -hex 32`. For the
backup export, the passphrase sets the strength, not AES.

A session ticket only lets a client resume. tempeh's TLS 1.3 resumption
still runs a fresh key exchange, post-quantum where the client can, and
HTTP/3 takes no 0-RTT data, so a ticket broken later opens none of the
recorded traffic. Workers share their keys through Redis: use `rediss://`
for it, and they travel post-quantum like the rest.

Signatures stay classical: certificates (ECDSA or RSA, since browsers
take no ML-DSA certificates yet), the ID tokens of your identity provider,
Web Bot Auth (Ed25519) and Privacy Pass (RSA). These are checked while
the connection or sign-in happens, so recording traffic now gains an
attacker nothing; a forgery needs a working quantum computer at that
moment. They move to post-quantum when certificate authorities, identity
providers and those standards do.
