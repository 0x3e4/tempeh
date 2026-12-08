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

## Seeing it

Each client request tempeh ended TLS for carries the group agreed and whether it
was post-quantum. tempeh reads the hello's `supported_groups` too, so it
tells a client that could not from one that could and was not given it.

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
