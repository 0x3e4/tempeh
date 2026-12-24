# Kernel blocking

Without an enforcer, a blocked client still costs a TCP handshake, a TLS
handshake and an HTTP parse on every attempt. With **`tempeh enforce`**
running, repeat offenders are dropped by the Linux kernel (nftables) before
any of that.

```sh
docker compose --profile kernel up -d --build     # Linux host: adds the enforcer container
docker compose exec tempeh-a tempeh ctl blocklist # what tempeh-a has dropped in the kernel
sudo nft list table inet tempeh                   # the rules, with drop counters
```

Without Docker, run `sudo tempeh enforce -ports 80,443 -token-file /path/read.token`.
`-dry-run` prints the nftables script instead of applying it.

Behind a CDN the kernel sees only the CDN's addresses. There, a list at
Cloudflare can refuse the banned ones instead:
[Blocking at the CDN](blocking-at-the-cdn.md#blocking-at-the-cdn).

## What goes to the kernel

- **IP and CIDR bans,** with `kernel.include_bans` (on by default). JA4 and
  swarm bans can't be enforced at packet level.
- **Clients whose reputation reaches `kernel.escalate_penalty`** (default
  300; 0 turns escalation off). They stay blocked for `kernel.escalate_ttl`
  (10 min). Each blocked request adds 25, so a client gets there after
  about a dozen blocked attempts in a short time.

**Only direct peers are escalated.** Their address is proven by the TCP
handshake, so this can't be used to block someone else's address with
spoofed packets. Addresses learned from `X-Forwarded-For` are never
escalated: behind a CDN or load balancer the packets come from the proxy,
and a kernel block would hit everyone. An address from the PROXY protocol
counts as a direct peer: the balancer saw the handshake, and when it runs
on the same host the packets come from that address.

**Private ranges are never escalated by default**
(`kernel.never_escalate`: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).
That is where load balancers live, and one missing from `trusted_proxies`
would otherwise get dropped, taking every client behind it along. Bans
still apply there.

> [!TIP]
> tempeh logs a warning (once per peer) and counts
> `tempeh_untrusted_forwarded_total` when an untrusted peer sends
> `X-Forwarded-For`. That is the typical sign of a proxy missing from
> `trusted_proxies`.

| Key | Default | What it does |
|---|---|---|
| `kernel.escalate_penalty` | `300` | the reputation that sends a client to the kernel; 0 disables |
| `kernel.escalate_ttl` | `10m` | how long an escalated client stays dropped |
| `kernel.max_entries` | `100000` | entries in the blocklist; when it is full, expired ones go, else the one that expires soonest |
| `kernel.include_bans` | `true` | also drop ip and cidr bans; applies on reload |
| `kernel.never_escalate` | the private ranges above | never escalated or offender-banned; nor an IPv6 client whose /64 holds one |

## How the enforcer runs

**Privileges stay separate.** tempeh stays unprivileged. The enforcer is
the same binary in its own container. It has only `CAP_NET_ADMIN` and host
networking, and reads the blocklist with the read-only token. It
long-polls `GET /v1/blocklist`, so a new block is in the kernel within
milliseconds.

**Several workers.** The enforcer follows every worker's blocklist
(`-url http://127.0.0.1:9000,http://127.0.0.1:9001` in `compose.yml`) and
drops what any of them blocks. A worker that can't be reached keeps its
entries for two minutes, long enough for a restart. With `cluster.redis`, a
worker answers `GET /v1/blocklist` with 503 until it has read the shared
list once, for up to 30 seconds: just started, it knows only its own
escalations, and the enforcer would lift the others'. Meanwhile the
enforcer keeps the list it had. If Redis does not answer by then, the
worker gives its own list. What a worker takes from the shared list it
takes as it would escalate itself: nothing of its `kernel.never_escalate`
(a worker on an older config), and nothing that expires more than twice
`escalate_ttl` from now, or 24 hours if that is longer. An unblock on any
worker removes an entry for all of them, also one it does not enforce
itself.

**Fail-safe.** Every kernel entry has a timeout; permanent bans are
refreshed every minute, with an `-max-ttl` of 1 h. If tempeh or the
enforcer stops, blocks expire on their own instead of locking people out
forever. The enforcer removes its table on shutdown (`-keep` to retain it).

**Scoped.**

- Only the given ports are dropped (`-ports 8080,8443`), TCP and UDP, so
  HTTP/3 (QUIC) on the same port is covered and SSH and other services
  keep working.
- Loopback and link-local can never be blocked. `-never` protects more
  ranges, such as your office or monitoring.
- Ranges broader than /16 (IPv4) or /32 (IPv6) are refused.

| Option | Default | What it does |
|---|---|---|
| `-ports` | (required) | the ports to protect, TCP and UDP: `80,443`. `all` blocks every port, SSH included |
| `-url` | `TEMPEH_ADMIN_URL`, else `http://127.0.0.1:9000` | the admin API; several workers' URLs separated by commas |
| `-token`, `-token-file` | `TEMPEH_READ_TOKEN`, `/data/read.token` | a read (or admin) token |
| `-never` | | more prefixes never to block, separated by commas |
| `-max-entries` | `100000` | the most ranges in the kernel |
| `-max-ttl` | `1h` | the longest timeout of an element |
| `-table` | `tempeh` | the nftables table (inet family) |
| `-nft` | `nft` | the nft binary |
| `-keep` | off | keep the table (and its blocks, until they time out) on exit |
| `-dry-run` | off | print the nft scripts instead of applying them |

**How it works:** one table `inet tempeh` holds two interval sets with
per-element timeouts and a `prerouting` chain at priority `raw` (-300).
That is ahead of connection tracking and Docker's port mapping, so it also
works for published container ports. Updates are atomic `nft -f`
transactions.

**Unblocking:** `tempeh ctl unblock <ip>` lets a client start over: it
leaves the list, its reputation is reset, and the ban tempeh made for it as
a repeat offender is lifted. A ban a person made stays. The command names
those that still cover the address, and `tempeh ctl unban <id>` lifts them.

---

