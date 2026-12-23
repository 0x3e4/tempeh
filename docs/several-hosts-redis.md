# Several hosts (Redis)

With `cluster.redis`, the workers share their state through Redis or
Valkey (7 or later) instead of a data volume, so they can run on different
hosts. They also share what each worker otherwise keeps to itself, so the
load balancer no longer has to keep a client on one worker.

```yaml
cluster:
  node: a                 # or TEMPEH_NODE; one name per worker
  redis:
    url: redis://tempeh@redis.internal.example.com:6379/0   # or TEMPEH_REDIS_URL
    password_file: /run/secrets/redis_password
```

| Key under `cluster.redis` | What it does | Default |
| --- | --- | --- |
| `url` | `redis://[user:password@]host[:port][/db]`, or `rediss://` for TLS; or `TEMPEH_REDIS_URL` | none: no Redis |
| `password_file` | the password, when the URL has none (not both) | |
| `ca_file` | the CA of the server's certificate, for `rediss://` | the system's |
| `prefix` | starts every key (`tempeh:…`), so several clusters can share a server; letters, digits, `_`, `.` and `-` | `tempeh` |
| `events` | decisions the shared stream keeps, at least 1000 | 100 000 |

`cluster.redis` needs `cluster.node`: a name per worker.

> [!IMPORTANT]
> Whoever can read tempeh's keys can act as its admin (the token is there)
> and sign clearances, so keep Redis on a private network. Use `rediss://`
> for TLS (`ca_file` for a private CA) and an ACL user that may only touch
> tempeh's keys (with another `prefix`, change `~tempeh:*` to match).

```text
ACL SETUSER tempeh on >secret ~tempeh:* resetchannels +@all -@admin -@dangerous
```

## What Redis shares

**Counts.** A worker sees the others' numbers within `cluster.sync` (1 s).

| | Shared through Redis |
| --- | --- |
| **Per client** | requests, errors, 404s, distinct paths and cost per minute, early retries after a `Retry-After`, and reputation |
| **Per swarm** | every count and share, the distinct clients and URIs, and the swarm's reputation. The same for each network (`client.net_*`). |
| **Verified operators and MCP sessions** | the per-minute rates in `client.operator_rate_1m` and `mcp.rate_1m` |
| **Correlation counts** | what each worker counted for the [correlation rules](sigma-rules.md#correlation-rules), per group: every worker adds the others' counts to its own |
| **Lookups** | per service (GreyNoise, AbuseIPDB, ...), under its id: its answers (`<id>:<address>`, such as `greynoise:<address>`), the day's count (`<id>:day:<date>`), what it has left, its pause and its pace (`<id>:allowance:…`, `<id>:paused:…`, `<id>:next:…`) |
| **Reports to AbuseIPDB** | an address reported within the cooldown, and the day's count (`report:abuseipdb:ip:<address>`, `report:abuseipdb:day:<date>`; with `dry:` after `abuseipdb:` in a dry run); the latest 100 outcomes of all workers, with each one's node (`report:abuseipdb:latest`, gone 30 days after the last) |
| **Waiting rooms** | each host's queue: its places and when each was last active, its tickets handed out and let in, the ticket and the place each address (or pseudonym) holds (`room:<host>:*`, a room for some paths under `room:<host>/<name>:*`; gone a day after the last change) |
| **Unusual logins** | each account's usual places, merged from every worker's file at the start and written every hour (`login-known`, gone 30 days after the last write) |
| **Network error reports** | the latest 1000 reports browsers sent ([NEL](network-errors.md#network-errors-browsers-report)), with the worker that took each (`nel:latest`, gone 25 hours after the last) |
| **Page scripts** | what each host's pages load, each worker's own fields by its node, read by the others every minute; a new origin alerts once ([Page scripts](page-scripts.md#page-scripts), `pagescripts`: a worker takes out what it no longer keeps, any worker what no one reported for 30 days) |

A worker that is replaced, even on an empty disk, finds its predecessor's
numbers. Distinct clients and URIs are merged, so a client seen by two
workers counts once, and `ctl swarms` on any worker lists every swarm.
The lookups ask about an address once between the workers, `daily_limit`
is theirs together, and one worker takes each turn of the pace
([Lookups](sigma-rules.md#lookups)).

**State.**

| | Shared through Redis |
| --- | --- |
| **Kernel blocklist** | a client one worker escalates is on every worker's list, so `tempeh enforce` on each host blocks it. `ctl unblock` on any worker removes it everywhere. |
| **Bans, rule modes and exceptions, rule hits** | as with a shared volume, without the files. A ban's hits and a rule's hits add up over the workers (`rule_hits`), and a rollout keeps them. |
| **Upstream addresses drained or in maintenance** | in the `servers` hash: an address held on one worker is held on every one |
| **Cache purges** | in the `cache_purges` hash for an hour: a purge asked of one worker empties every worker's [cache](caching.md#purging) on its next sync |
| **Repeat offenders** | how many bans in a row each client had, in the `offenders` hash: a client one worker banned is banned longer by every worker next time |
| **[Bans for the CDN](blocking-at-the-cdn.md#blocking-at-the-cdn)** | one worker keeps the CDN's list (`edge_push:lead`), and another takes over within two minutes when it is gone. The others learn how the list is (`edge_push:look`). Which entries there are tempeh's is in the `edge_push` hash and beside each worker's bans. Where the dashboard was used from in the last day is in the `signed_in` hash, written by the workers with `edge_push` on. |
| **Privacy key** | with `privacy.addresses: pseudonymize`, the day's key of the pseudonyms, in the `privacy` hash, so every worker gives a client the same one |
| **Uploaded Sigma rules** | written to every worker's `sigma.custom_dir` |
| **SigmaHQ sync** | one worker downloads the rules, checks them and publishes the set. The others write it to their `sigma.sync.dir` and reload. |
| **[Subscribed rules](subscribing-to-rules.md#subscribing-to-rules)** | one worker looks at each source and publishes what it brought (`rules:sources`), with the changes taken or kept. The others write it to their `rule_sources.dir` and reload. |
| **[Shared rules](subscribing-to-rules.md#sharing-rules-between-your-own-tempehs)** | one worker publishes its rules (`rules:hub`) and every worker hands them out. The nodes and their last looks are in the `rule_hub_nodes` and `rule_hub_looks` hashes, the rules they sent in `rule_hub_inbox`, the key among the secrets. Keep the policy files alike: those of the worker that publishes are shared. |
| **Tokens and keys** | the admin and read tokens, the challenge key (a clearance from one worker counts on all) and the key behind the distinct counts of clients and swarms |
| **Secrets set on the dashboard** | the Apprise server, its destinations and key ([Alerts](alerts-apprise.md#alerts-apprise)), the services' keys (GreyNoise, abuse.ch, ...) and lists' links with a token, in the `secrets` table |
| **MCP grants** | what people allowed [MCP clients](mcp-access-to-tempeh.md#mcp-access-to-tempeh), the codes on their way to a grant, the sign-ins waiting, registered clients and the clients' [proposals](mcp-access-to-tempeh.md#proposals) (`mcp_grants`, `mcp_codes`, `mcp_requests`, `mcp_clients`, `mcp_proposals`): a client allowed on one worker works on all, and taken back on one it stops on all. A code, a refresh token or a decision on a proposal is claimed in Redis first, so two hosts never both take it. |
| **Stats of the last hours** | each closed minute of the retention period (`stats.retention`, a day), compressed, in a `stats-minute:<minute>` key that expires with it: a worker that replaces another (a rollout) starts with them, and replays from the stream only what is newer. The stream alone holds the last `cluster.redis.events` decisions, fewer than a busy day has. |
| **Stats of past days** | closed days in the `stats-days` hash ([All of it](built-in-dashboard.md#all-of-it-past-the-retention)) |
| **What the traffic looks like** | what tempeh learned of each host: the routes, countries, networks, JA4 fingerprints and User-Agent families its good requests come with, compressed, in the `learned-traffic` key, written every hour; a worker that replaces another keeps the two weeks it took to learn |
| **What the rules in shadow would do** | for each rule in shadow, the last seven days of what it would have done enforced (internal/rollout), compressed, in the `rollout-ledger` key, written every hour and as tempeh stops ([When a rule in shadow is ready](running-it-for-real.md#when-a-rule-in-shadow-is-ready)) |
| **Attacks** | the attacks under way and those ended this week (internal/campaign), compressed, in the `attacks` key, written every hour and as tempeh stops ([Attacks](attacks.md#kept-and-shared)) |
| **Anomaly alerts** | every worker sees the same anomalies; the first to claim one (`claim:anomaly:<id>:opened`) sends its alert, so a cluster says it once |
| **APIs' endpoints** | what each worker learned, in the `openapi:learned` hash, saved every minute; every worker lists and drafts all of it ([What clients use](apis-openapi.md#what-clients-use-discovery)) |
| **Workers** | each announces itself every `cluster.sync` with the version it runs and since when |

A worker that has no tokens and keys takes them from Redis and writes them
to its token files, so `tempeh ctl` on every host works with the same token.
One that started while Redis was down takes the cluster's keys once it
answers; its tokens, after a restart.

A secret changed on one worker reaches the others within `cluster.sync`.
Whoever reads tempeh's keys reads the secrets too.

[Snapshots](backup-and-restore.md#backup-and-restore) are not shared:
each host keeps its own, of its own tempeh.yaml. A restore made on one
passes its changes on like any other, the file's sections through the
config stream and the rules through their hashes.

Each worker checks what comes in against its own file, as ports, paths,
key files and routes off the guard differ from host to host. A section
put back elsewhere is not written here when a restore here would be
refused too ([what a restore refuses](backup-and-restore.md#putting-sections-back)):
it would change this worker's machine settings (`dashboard.listen`, a
key ending in `_file` ...) or take a route off the guard this file has
on it. Nor is a change of a section a restore leaves alone, nor a route
or backend saved in the editor there that keeps off the guard what this
file does not have off it. The audit log has it as failed, with
the setting: change it on that host by hand.

A change is judged by what it does to this worker's file, not by how it
is written. The config stream in Redis has no signature, and a change
that sets one key deep inside a section (`dashboard.roles.admin`), or
adds to a list (`trusted_proxies`), is held to the same rules as one that
puts back the whole section. What the dashboard and the API change
inside a section passes as before.

`ctl status` lists the workers that are running. The dashboard's *system* →
*status* shows each worker's state, version (marked when it differs from the
one you look at), start and last heartbeat.

**Streams.**

| | Shared through Redis |
| --- | --- |
| **Decisions** | a stream of the last `cluster.redis.events` decisions (100 000). The dashboard, `ctl events`, `ctl why`, `sigma test -since` and the stats on every worker show every worker's decisions. |
| **Audit records** | a stream of the last 50 000, which the [audit log](reporting-and-grafana.md#audit-log) reads, so it shows what was changed on every worker |
| **Changes written into tempeh.yaml** | a stream of the last 1000 ([Written into tempeh.yaml](changing-things-from-the-dashboard.md#written-into-tempehyaml)): each worker makes the others' changes in its own file |

Each worker still writes its own `events.<node>.jsonl`, for your SIEM and
for `simulate`, and its own `audit.<node>.jsonl`.

**What stays per worker:** the concurrency cap per client
(`limits.max_inflight_per_client`), the tarpit, the learned route costs,
robots.txt, the [site looks](pages.md#the-sites-own-look) of `pages.from_site`, alerts and the
counters on `/metrics` (`sum()` them).

## How the workers sync

A request never waits for Redis. Each worker counts in memory as before
and, every `cluster.sync`, sends what changed and gets back the others'
numbers for the same clients and swarms, in one round trip.

Each worker writes only its own field of a key, so nothing is counted twice.
Keys expire when nothing in them counts any more: a few minutes after a
client's last request, later if it still has a reputation or a
`Retry-After` running. Bans, modes and the blocklist carry a version, so the
others only read them when it changes.

## When Redis is down

Every worker goes on with what it has, and requests are not slowed down.
`tempeh_cluster_redis_up` drops to 0 and the log says so once. *system* →
*status* shows *Redis unreachable* in red beside when this worker last
synced; while all is well it shows *Redis connected* and the `cluster.sync`
interval.

**Changes need Redis.** A worker that started before Redis answered serves
from its files, but refuses changes to bans, rule modes and exceptions, tokens, shares,
bypasses, hosts, routes and bot rules (503, *not shared yet*) until Redis
does. Made to its file alone, a removal would come back when it joins, and a
ban or a rule mode would be lost. Meanwhile repeat offenders are not banned
(their reputation still blocks them), and a Sigma sync that would start new
rules in shadow waits.

**When Redis comes back without its data** (no persistence), the workers
give it their bans, rule modes, blocklist, keys and those tables again, as
they have them. Each worker sees the loss for itself, whoever writes first:
a set that starts again has a version far from the one the worker read
(it starts at a random number, and a write only adds one). The first gives
the set all it holds, the others what the set lacks of theirs, so nobody's
newer value is overwritten with an older one and nobody drops what the
first did not have. A removal made in the first minute after a worker saw
the loss (an unban, a revoked token, a bypass ended) holds: when a worker
that sees the loss later gives the entry back, the worker that removed it
takes it out again at its next sync, unless it was set again since. This
holds while `cluster.sync` stays well below a minute. Each
worker also keeps its files as Redis has them, so a worker that restarts
later brings back nothing that was removed.

> [!TIP]
> Turn on persistence (RDB or AOF) anyway: the decision stream and the
> counters are not restored. And a removal made in the few seconds before
> Redis lost its data can still come back from a worker that had not picked
> it up yet (`cluster.sync`), and so can a removal made for longer than a
> minute while a worker could not reach Redis. Deleting an uploaded Sigma
> rule or policy right after a loss can bring it back from a worker that
> still has its file; delete it again.

**Coming from a shared volume:** add `cluster.redis` to every worker and
restart them one at a time. The first one to reach Redis brings the bans,
rule modes, uploaded Sigma rules and tokens from its files. The shared
volume is no longer needed after that, but nothing breaks if it stays.

| Metric | |
| --- | --- |
| `tempeh_cluster_redis_up` | 1 if the last exchange with Redis worked |
| `tempeh_cluster_events_queued`, `tempeh_cluster_events_dropped_total` | decisions waiting for the stream, and the ones that never got there |

---

