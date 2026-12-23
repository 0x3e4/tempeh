# Alerts (Apprise)

tempeh sends alerts through [Apprise](https://github.com/caronc/apprise-api),
so any of its ~100 services works: Discord, Slack, Telegram, ntfy, Matrix,
Gotify, Pushover, email and more. tempeh only talks to apprise-api over HTTP:
the one in `compose.yml.example` (`caronc/apprise:2.1.0`, profile `notify`)
or one of your own, elsewhere.

```sh
docker compose --profile notify up -d --build
```

Then tell tempeh where it is and where messages go, in one of three places.

**On the dashboard** (admins): *configure* → *integrations* → *Alerts*
takes:

- the server (`http://apprise:8000`);
- the destinations (one Apprise URL a line, such as
  `ntfy://ntfy.sh/my-topic`), or a saved configuration's key and tag;
- which events to send, how long to gather them, and the attack threshold.

*send a test* sends one message at once and says whether Apprise took it.
A change takes effect at once, on every worker.

The server, the destinations and the key can hold passwords and tokens, so
the dashboard keeps them as secrets: in `secrets.json` in the data
directory, readable by tempeh alone (0600), and with `cluster.redis` in a
table every worker reads. They are never in tempeh.yaml and never shown
again (the page says *set here* and how many destinations). The audit log
names only the fields changed and the server's host. The rest goes into
tempeh.yaml where tempeh may [write it](changing-things-from-the-dashboard.md#written-into-tempehyaml).

**In the environment,** which wins over both; the dashboard says so and
leaves it alone:

```sh
# .env next to compose.yml
TEMPEH_APPRISE_URL=http://apprise:8000
APPRISE_URLS=discord://webhook_id/webhook_token ntfy://ntfy.sh/my-topic   # for the apprise service
# or TEMPEH_APPRISE_URLS=... to have tempeh send the destinations itself
```

**In tempeh.yaml,** under `notify` (taken up on reload):

```yaml
notify:
  apprise_url: http://apprise:8000
  urls: []                 # or the server's own (APPRISE_STATELESS_URLS)
  events: [escalation, attack, bypass, reload_error, sigma_sync, rule_source, mcp, anomaly, edge_push]   # also: ban, login_unusual, page_script
  batch: 30s
  attack_blocks_per_min: 300
```

| Key | Default | What it does |
|---|---|---|
| `apprise_url` | | the apprise-api server; empty: no alerts |
| `urls` | `[]` | stateless: the Apprise URLs to send to |
| `key` | | a saved apprise-api configuration (`POST /notify/<key>`), instead of `urls` |
| `tag` | | with `key`: only its destinations with this tag |
| `events` | all but `ban` | the events to send (table below) |
| `batch` | `30s` | one message per window, however many events |
| `attack_blocks_per_min` | `300` | blocked requests a minute that start an attack |
| `timeout` | `10s` | per delivery |

tempeh never sends to the cloud's instance metadata or link-local
addresses, whoever set the server; an Apprise server on the same host
(loopback) is fine.

## What is sent

| Event | When |
|---|---|
| `escalation` | a client was added to the kernel blocklist (with its last request, client type, JA4), or a repeat offender was banned |
| `attack` | blocked requests per minute exceeded `notify.attack_blocks_per_min` (with top clients, rules and paths), and again when it ended: after 5 minutes in a row at no more than half of it |
| `bypass` | protection was turned off or back on, or everyone is challenged |
| `reload_error` | a config or rule reload failed; the previous rules stay active |
| `sigma_sync` | `sigma.sync` brought new, changed or removed rules (ids and titles, and how to enforce them) |
| `rule_source` | a [source of subscribed rules](subscribing-to-rules.md#subscribing-to-rules) brought new, changed or removed rules, or a change to an enforced one waits for you; also a rule that [a node sent](subscribing-to-rules.md#rules-from-the-nodes) |
| `mcp` | an [MCP client](mcp-access-to-tempeh.md#mcp-access-to-tempeh) banned, unbanned, forgave or challenged everyone, or showed a code or refresh token that was used before (the grant ended) |
| `anomaly` | traffic left what is normal for the hour, a host's anomalies in one message, and again when they ended ([Anomalies](anomalies.md#anomalies)) |
| `login_unusual` | a good login came from a country, a data centre or Tor its account never logged in from, or farther from its last one than anyone travels in the time between, once an hour per account at most ([Unusual logins](logins.md#unusual-logins)) |
| `page_script` | a site's pages ran a script from an origin new to them, or sent data to one, as several networks' browsers reported, with the pages and addresses; 5 an hour per host at most. Also once a day when a host's inventory is full ([Page scripts](page-scripts.md#new-origins)) |
| `edge_push` | the [list of bans at the CDN](blocking-at-the-cdn.md#when-cloudflare-throttles) cannot be kept: people whose ban is over are still refused there for 15 minutes, or new bans do not reach it for an hour. Or no worker keeps it. Again each day, and once it is kept again. It names no address |
| `ban` | a ban was added on the dashboard, through the API or with `tempeh ctl ban` (off by default) |

What a message looks like:

```
tempeh: 1× escalation, 1× ban
• kernel block 10.98.0.2/32
  reputation 75 (threshold 60), blocked for 10m0s
  last request: GET /.​env
  client: unknown, other
  details: tempeh ctl why 6c1f0a9e2b7d4410
  decision: block (sensitive-files)
• ban cidr 198.51.100.0/24
  for 1h0m0s, reason: abuse report #42
```

**Batching.** Events within `notify.batch` (30 s) are sent as one message,
so a large attack produces a few alerts, not thousands.

**Safe with attacker-controlled text.** Alerts contain only what tempeh
derived itself: client category and family, rule ids, reputation and the
request id (`tempeh ctl why <id>` shows the rest). The only exception is
the request path, reduced to ordinary path characters. User-Agents and
query strings are never included: they may be chosen to phish you or may
carry secrets. Link markup, auto-linkable URLs and domains, and `@`
mentions are defused, because chat services render even plain text.

**Delivery.** It never blocks request handling. A failed delivery is
retried once on network errors and 5xx. It is not retried on 424 (partial
delivery), so you don't get duplicates. Counts appear in
`tempeh_notifications_{sent,failed,dropped}_total`, and on the dashboard
with when the last message went out and why the last one failed.

---

