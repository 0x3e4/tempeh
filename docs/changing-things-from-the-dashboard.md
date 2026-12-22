# Changing things from the dashboard

The page only reads unless you turn this on. Who may then change what is up
to [roles](signing-in-and-roles.md#signing-in-and-roles). Without any roles, whoever gets past your
authenticating proxy can turn tempeh off, so only do it behind a login:

```yaml
dashboard:
  hosts: [tempeh.example.com]        # required: the name the proxy forwards
  actions: true
  user_header: X-authentik-username  # who it was, in the audit log; or TEMPEH_DASHBOARD_USER_HEADER
  default_user: dashboard            # who it was when no header says (TEMPEH_DASHBOARD_DEFAULT_USER)
```

`actions` needs `hosts`: without it, every change is refused.
`user_header` is the header your login proxy names the signed-in user in:

| Login proxy | `user_header` |
| --- | --- |
| Authentik | `X-authentik-username` |
| oauth2-proxy | `X-Forwarded-User` |
| Authelia | `Remote-User` |

Put it in `.env` as `TEMPEH_DASHBOARD_USER_HEADER` to keep `tempeh.yaml` the
same for everyone; `./setup.sh` asks for it. Without one, or when the proxy
sends none, changes are by `default_user`. The account at the sidebar's
foot then says so and shows the name as a label, a plain word
capitalised: *Dashboard*.

> [!IMPORTANT]
> The header names, it does not authenticate. The proxy decides who gets
> in, and must replace whatever a client sent in that header. Give it [a
> secret](signing-in-and-roles.md#the-login-proxys-secret) to send, or
> whoever reaches the port past it can write the header too.

## What the dashboard can change

With `actions` on, the page offers:

- a bypass, and *challenge everyone*;
- bans and unbans, of a client or a swarm, and unblocking from the kernel
  list;
- upstream addresses drained or put in maintenance;
- a mode per rule, adding rules, reloading them and fetching the Sigma
  rules;
- for admins, also the score thresholds, hosts, routes, bot rules, MCP
  endpoints, APIs, tokens,
  the pages' look and texts, alerts, address lists, rule subscriptions, the lookups, the
  network settings and a host's own robots.txt lines.

The [roles](signing-in-and-roles.md#signing-in-and-roles) say who may do which. Every change goes
to the audit log. Only a page of the dashboard itself can make one: a form
on another site is refused, even with the proxy's cookie. `ctl` and the
admin API do the same with the admin token, or a [token with a
role](reporting-and-grafana.md#tokens-with-a-role).

## Bypass and under attack

**Bypass.** `tempeh ctl bypass shop.example.com -for 30m`, `all` for every
host, or the *bypass* menu. For a while, tempeh forwards everything, to tell
whether it is what breaks a site.

- It ends by itself, after at most 24 hours.
- Rules keep running, and each decision shows what they would have done,
  like a rule in shadow mode. Bans don't apply, and nobody earns a penalty.
- The concurrency cap per client stays, because it protects tempeh.
- The page says it is on for as long as it is, and `notify` sends an alert
  when it starts and ends (`bypass` in `notify.events`, on by default).
  Challenging everyone counts as `bypass` too.

**Under attack.** `tempeh ctl attack all -for 1h`, or *challenge everyone*
in the same menu: the opposite of a bypass. Whoever hasn't passed a
challenge gets one, for at most 24 hours.

Rules that `allow`, verified bots and MCP clients are spared. A closer entry
wins, so one host can be under attack during a bypass for all.

**Waiting room.** `tempeh ctl wait shop.example.com -for 2h`, or *open the
waiting room* in the same menu: past the visitors the host takes, the
others wait their turn on a page (see [Waiting room](waiting-room.md#waiting-room)).
The rules keep enforcing.

## A misjudged client

In a decision's trace, or with `tempeh ctl`:

- **Forgive** (`ctl forgive <ip>`) clears its reputation, its kernel block
  and the bans tempeh made for it ([repeat offenders](how-a-decision-is-made.md#repeat-offenders)).
  It is for someone who earned a penalty honestly and shouldn't carry it.
- **Always allow** (`ctl allow <ip>`) adds a rule that lets the address past
  every rule, for good. *Rules* lists it, and deleting it there ends it. It
  is for addresses that stay yours: on a dynamic one, the next owner gets
  the same.

A ban is neither: `allow` doesn't lift it, because bans are checked first.

## Adding and testing rules

*Test a rule* can add what you tested, Sigma or CEL. A rule starts in
shadow, and *Rules* switches it to enforce. A CEL rule can be pasted with or
without `rules:` around it.

### The score thresholds

*Rules* has *Thresholds* below the list: from which score a request is
challenged, tarpitted or blocked (`thresholds` in tempeh.yaml). Everyone
sees what runs; an admin, where tempeh writes its file, changes them there.
As you type, it says what the rules would decide over the last 24 hours'
decisions in memory with the new values instead of those that run: how
many would end differently, from what to what, with a link to some of
them. Saving writes them into tempeh.yaml and reloads, every worker with
Redis.

*For* picks whose: empty for every host, or a host name or `*.domain` for
thresholds of its own ([Hosts of their
own](how-a-decision-is-made.md#how-a-decision-is-made)). The form starts
from what decides that host now, and the preview counts only the requests
the entry would decide. The hosts that have their own are listed above
the form, with *change* and *remove*; a host removed is decided by every
host's thresholds again. The dashboard writes all three for a host, where
tempeh.yaml may also set one or two.

The preview works from the rules that matched each request. It leaves out
what tempeh decided past the rules (a bypass, the waiting room, a solved
challenge), and it does not know which clients have solved a challenge:
those are let through anyway. Challenge must be below tarpit and block,
tarpit below block; 0 turns challenge or tarpit off.

### Editing your own rules

A rule you added or uploaded has *edit* in *Rules*. It opens in *Test a
rule*, marked with its id and mode, and *save* puts it back in its place:
a rule in enforce stays in enforce. *save in shadow* sets it to shadow
instead, to watch the change first. Test the draft before you save a rule
that enforces.

A new id makes the draft a new rule, and the one you edited stays. The rules
in tempeh's own files can't be edited here: load one into *Test a rule*,
give it an id of its own, and turn the original off.

A rule that does not load, such as one edited by hand into a mistake, is at
the top of *Rules* with why. CEL rules go to `policies` next to
`state.bans_file`, or `policies_dir`, and can be edited there too; the rules
in your own files stay read-only.

**Hits** count every worker's matches since the rule was added, and a
restart or a rollout keeps them: in Redis with a cluster (`rule_hits`),
else in `rule-hits.json` next to `state.bans_file`, else for this run only.
Each worker adds its own every 30 seconds and as it stops, so another
worker's newest hits show up within half a minute. A deleted rule starts
over. `tempeh_rule_hits_total` on `/metrics` stays this worker's, as a
counter should.

A click on a rule's hits opens *Decisions* searched for `rule:<id>`. It
finds only the decisions tempeh still keeps, so often fewer than the hits.
Matches an exception took are behind the rule's *except* line instead.

**Test a rule** evaluates a Sigma or CEL rule without loading it:

- **Against recorded traffic:** the requests in memory, or the event logs
  of every worker for the last hour up to 7 days. It shows how many match
  and the newest of them, each with what the rule read of it marked under
  its line (`client.asn 396982`, `cs-uri-query /shell.php?cmd=id`), so you
  see why it matched. A click opens the request in place: its line, its
  headers (one the rule read marked), its body's shape and what tempeh knew
  of the client; from there one in memory opens its trace.
- **Against a request:** paste one as raw HTTP (request line, headers, a
  blank line, the body; LF or CRLF, chunked or not). It shows whether the
  rule matches, and what tempeh would do with it under the loaded rules and
  `limits.body`, with every rule and limit that matched, and what the rule
  read of it. The rule is optional, so this also answers "would we block
  this proof of concept?".

A CEL rule that compares a value with a constant of another kind is
flagged above the result, and in the log and on *status* when it loads:
`mcp.endpoint` is `true` or `false`, so `mcp.endpoint != ""` holds for
every request, and `client.asn == "396982"` for none. CEL takes such
comparisons, since the variables are dynamic; they are almost always a
mistake. A header, there on some requests only, is not judged.

The test itself changes nothing. Adding what you tested is a step of its
own, for admins; `tempeh ctl sigma add` does it too. One test runs at a
time, a scan of the logs stops after 30 s, and the drafts stay in your
browser.

## Written into tempeh.yaml

What the dashboard and the admin API change of what tempeh.yaml holds goes
into tempeh.yaml itself. The file is what runs, and either side can change
either: a host added on the dashboard is in `hosts`, and a host written
there by hand can be taken out on the dashboard.

```yaml
write_config: auto   # auto (the default): when tempeh may write the file; on: refuse a change it cannot write; off: never
```

| Changed on the dashboard | Written as |
| --- | --- |
| Hosts served | `hosts` |
| Routes (*Upstreams*) | `routes.<host>`, with the host in `hosts` when it lists names |
| Bot rules (*Bots*) | `bots.categories.<category>` |
| Rule modes | `rule_modes.<rule id>` |
| Rule subscriptions (*Rules*, *Subscribed rules*) | `rule_sources.sources`; which changes were taken or kept, in `rule_sources.dir`; a hub's token with the secrets |
| Rules shared with your other tempehs (*Rules*, *Rules you share*) | `rule_hub`; the nodes in `rule-hub-nodes.json` and the rules they sent in `rule-hub-inbox.json` next to the bans, or Redis |
| Rule exceptions (*except here*) | `rule_exceptions.<rule id>` |
| Score thresholds (*Rules*, *Thresholds*) | `thresholds.challenge`, `thresholds.tarpit`, `thresholds.block`; a host's own `thresholds.hosts.<host>` |
| MCP endpoints (*mcp*) | `mcp.endpoints`, each where it stands ([more](mcp-servers.md#adding-and-changing-mcp-endpoints)) |
| APIs (*apis*) | `openapi.apis`, each where it stands ([more](apis-openapi.md#apis-on-the-dashboard)) |
| The pages' look and texts | `pages`, or `pages.hosts.<host>` |
| Markdown and search for AI agents (*hosts*) | `markdown.hosts`, `agent_search.hosts` |
| What the upstream is told, gRPC (*network*) | `network`; a host's own `network.hosts.<host>` |
| A host's own robots.txt lines (*Bots*, *robots.txt*) | `robots.hosts.<host>` |

Bans, bypasses, upstream addresses drained or in maintenance, tokens and
shared links are not settings of the file: they expire, or hold secrets,
and stay in the data directory.

The dashboard tells admins where their changes go once, at the foot of
*status*: the file, or why it is not written.

### How a change is written

- **Only the setting changes.** tempeh finds the one key or list item in
  the file and rewrites those lines. Every comment, blank line and other
  setting stays as it was.
- **One-line lists stay one line** (`hosts: [a, b]`) while they fit, and the
  comment at their end stays.
- **Never the whole file.** tempeh never writes the whole configuration
  back, which holds values from the environment (tokens, the Redis
  address).
- **The file as it is now.** Each change reads the file again under a lock,
  so an edit made by hand a moment ago is the base.
- **Checked first.** The result is loaded as tempeh would load it, and a
  change it would not start with is refused before it reaches the file.
- **Precise or refused.** After each edit the file must hold what it held
  before with this one change made. YAML the edit cannot place safely
  (tags, anchors, `?` keys) makes the dashboard say so, and the change is
  made in the file by hand.
- **The version before** is kept in `config-history/` next to
  `state.bans_file`, the newest 50 (for the whole setup at a moment, rules
  included, see [Backup and restore](backup-and-restore.md#backup-and-restore)). The [audit log](reporting-and-grafana.md#audit-log) has what
  changed, line by line (`config_diff`), without the user, password, query
  or fragment of an http URL in it, and of any other URL (an Apprise one)
  without what follows its scheme. The lines around a change, which come
  from parts of the file it did not touch, show their keys only. A changed
  line shows its value only when it is a plain `key: value` under a key
  that names no secret (`client_secret`, a token, a key, a password) and
  is not a header written with capitals, or a list item that is a host,
  an address or a method; a URL shows its host only. Anything else (a
  value over several lines, a `{...}` or `[...]` value, any other list
  item, a comment) shows its shape only. Two changes far apart are two
  parts, and a change too large to list is told by its size.
- **Upstreams with a user and password** in their URL are written as given,
  as they would be by hand: the file keeps its mode (0640 in the image).
- **A change made on what the dashboard showed** goes in only while the
  file still holds that: one someone changed meanwhile (by hand, another
  admin) is refused, and the page shows it as it is now.

The quick route form replaces or removes a host's single route to one
address; the [route editor](quick-start.md#editing-routes-and-backends-on-the-dashboard)
changes any host's routes and the backends. Taking out a host on
*Upstreams* takes all of its routes out.

### Other workers and hosts

**The other workers** on the data directory take a change up within
`cluster.sync`. A change made by hand waits for a reload, as ever:
`tempeh ctl reload`, SIGHUP, `watch_rules` or the dashboard's *reload
rules*.

**Workers on other hosts** (`cluster.redis`) each have a tempeh.yaml of
their own. A change goes to them through Redis, and each makes it in its
own file, as the dashboard would there, so their own comments and settings
stay. A host written in capitals or quoted in one file is found there as it
is written.

- A change that comes twice is made once.
- A worker that was down makes what it missed when it is back, and one that
  joins makes what the others changed. Redis keeps the last 1000 changes.
- A worker whose file cannot take a change (read-only, changed by hand so
  it would not load) says so in the [audit log](reporting-and-grafana.md#audit-log), as each change
  made there does.

> [!WARNING]
> Let every worker write its file, or none: a worker that does not makes
> no change the others wrote.

### Where tempeh may not write the file

Where the file is mounted read-only or owned by another user, changes are
kept in the data directory as before, and what the file sets stays fixed on
the dashboard; *configure* → *hosts* says which it is. The image's own copy
is read-only.

`./setup.sh` asks. By default it puts the file in `config/tempeh/`, a
folder of its own that it hands to tempeh's user (65532) with your group
allowed to edit, and mounts that writable, while the rest of `config/`
stays read-only. Answer no for a read-only file and `write_config: off`. By
hand:

```yaml
environment:
  TEMPEH_CONFIG: /config/tempeh.yaml
volumes:
  - ./config/tempeh:/config   # sudo chown -R 65532:$(id -g) config/tempeh && sudo chmod 2770 config/tempeh
```

A file bind-mounted on its own is written in place, as it cannot be
replaced.

**Running `./setup.sh` again** writes tempeh.yaml anew from its answers,
which takes the changes made on the dashboard out of it. The version before
is kept beside it (`tempeh.yaml.bak-<time>`) and in `config-history/`.

<details>
<summary>What the data directory kept before</summary>

Hosts, routes, bot rules, rule modes and rule exceptions changed on the dashboard while
tempeh did not write its file go into tempeh.yaml once, when tempeh starts
and may write it, and out of the data directory. The audit log lists what
was taken and who had made it.

A route kept there for a host the file has a route for never took a
request, and is dropped, which the audit log says too. Until it can be
taken (Redis not answering, a file that would not load), it stays in effect
where it is, and tempeh tries again every minute.

</details>

