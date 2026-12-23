# Built-in dashboard

tempeh serves a web page of its own, with no Prometheus, Grafana or extra
container: traffic, every decision with its reason, and the state of what
tempeh runs. The page only reads until you [turn on
changes](changing-things-from-the-dashboard.md#changing-things-from-the-dashboard), and [roles](signing-in-and-roles.md#signing-in-and-roles)
decide who sees and does what.

## The pages

A sidebar floats at the left and lists the pages in four groups, each with
its icon. Its « button folds it to a rail of the icons alone, leaving wide
tables the room, and the browser keeps it folded until » opens it again.
While it is folded, pointing at the rail (or moving into it with the Tab key)
opens it over the page for a moment, and the page stays where it is. On a
phone the sidebar is a bar, and the menu button at its right end slides the
pages in from the left; a tap beside them or Escape closes them.

The sidebar's foot stays in sight while the pages scroll: the *Docs* link
and your account, with your name and role. A click on the account opens
the role and which of your names gave it, such as `group:tempeh-admins`
(or that `dashboard.roles` names no one for it; see
[Who gets which role](signing-in-and-roles.md#who-gets-which-role)), the
language shown, which opens the others, and *Sign out* with OIDC. When the
login proxy sends no name, the account is `default_user` as a label, a
plain word capitalised (*Dashboard*).

A section that has nothing yet while the page loads shows a skeleton
in its place. A field names what goes in; an example in it starts with
*e.g.*, and *default:* says what applies when it is left empty. A page
your role cannot open, such as *Audit* or *Backups*, sends you to the
overview and says what it needs.

| Group | Page | What it shows |
| --- | --- | --- |
| Monitor | *Overview* | traffic, the world map, what was saved, the top lists, the TLS of the clients ([The TLS hello](client-signals.md#the-tls-hello)), logins and routes |
| | *Statistics* | requests, visitors, performance, security, the cache and the upstream over the window, each a tab of figures set against the window before, a chart and its top lists ([more](#statistics)) |
| | *Decisions* | the decisions, searched and filtered, each with why beside it |
| | *Anomalies* | where traffic left what is normal for the hour, the rules made from it, and the last week at a glance ([Anomalies](anomalies.md#anomalies)) |
| | *Bots* | each category, the bots that came, the bot score and the swarms ([Bot management](bot-management.md#bot-management)) |
| | *Bans* | the active bans, each with the flag of where it came from and, with `edge_push`, whether [the CDN has it](blocking-at-the-cdn.md#on-the-dashboard) |
| Protect | *Rules* | the [rules subscribed to](subscribing-to-rules.md#subscribing-to-rules) and the changes that wait, the rules, those [shared with your other tempehs](subscribing-to-rules.md#sharing-rules-between-your-own-tempehs), the score thresholds ([changed here](changing-things-from-the-dashboard.md#the-score-thresholds), with a preview) and the rule tester |
| | *APIs* | with `openapi.apis`: each API's document and the endpoints learned from its traffic; admins add and change APIs there ([APIs](apis-openapi.md#apis-on-the-dashboard)) |
| | *Cache* | with `cache.hosts`: the share of requests answered from the cache, and the requests and bytes it spared the upstream, over time; what the worker answering keeps, the purges of the last hour, and a purge for an operator ([Caching](caching.md#on-the-dashboard)) |
| | *Waiting rooms* | the rooms open and the visitors inside and waiting, how many each takes (changed there by an admin), the upstreams' load `auto` judges by, the rooms over time (waiting, let in, the wait), the rooms set for a time and those for some paths, set there by an admin ([Waiting room](waiting-room.md#watching-it)) |
| Configure | *Hosts* | the names served, those refused with 421, and for AI agents each host's [Markdown](markdown-for-agents.md#on-the-dashboard) and [search](search-for-agents.md#on-the-dashboard) |
| | *Upstreams* | the routes |
| | *Network* | what the upstream is told of the client (country, True-Client-IP, pseudo IPv4) and whether gRPC passes, for every host and a host's own, changed there by an admin; how tempeh listens ([Network](network.md#on-the-dashboard)) |
| | *Access* | shared links and API tokens, for those who may see them |
| | *MCP* | the [MCP servers](mcp-servers.md#mcp-servers-on-the-dashboard) behind tempeh, which admins add and change; tempeh's own MCP server and the clients allowed |
| | *Integrations* | the services, each with its state, beside the one open ([more](#integrations-on-the-dashboard)) |
| | *Pages* | the editor for the challenge and blocked [pages](pages.md#pages), with a preview |
| System | *Status* | the workers, the version each runs and how they sync; the rules and lists tempeh loads, and the [bans at the CDN](blocking-at-the-cdn.md#on-the-dashboard); the upstream addresses and whether each is in use; the TLS connections tempeh makes itself, post-quantum or classical ([Post-quantum TLS](post-quantum.md#tempehs-own-connections)); the network errors browsers reported; what the sites' pages load, with new origins first, *known* and *forget* for an operator, and a note on a full host ([Page scripts](page-scripts.md#page-scripts)); folded away, where the data is kept (files, Redis or memory) |
| | *Audit* | for admins: who changed what ([Audit log](reporting-and-grafana.md#audit-log)) |
| | *Backups* | for admins, with `dashboard.actions`: the snapshots of the setup, one against what runs now, sections put back, exports and imports ([Backup and restore](backup-and-restore.md#on-the-dashboard)) |

### Integrations on the dashboard

*Integrations* lists the services on the left, each with a word or two on
its state (*on*, *off*, *needs a key*, *dry run*), and shows the one picked
beside the list: [alerts](alerts-apprise.md#alerts-apprise), each [lookup](sigma-rules.md#lookups)
service ([GreyNoise](sigma-rules.md#greynoise) among them), the [service keys](sigma-rules.md#integrations) and the
[address lists](sigma-rules.md#address-lists). AbuseIPDB's page holds its lookup and
the [reports](sigma-rules.md#reports-to-abuseipdb) to it, one under the other. The
address lists are for everyone, the rest for admins. The one open is in
the address (`&int=alerts`, `&int=lookup:greynoise`). On a wide screen
its form sits on the left and what it did on the right; on a phone the
list comes first, two to a row. A lookup that waits for a key links to the service
keys.

**Wide screens.** The pages take the whole width of the window, on 2K, 4K
and ultrawide screens too, with margins that grow a little with it. From
2400 pixels the rules and their thresholds, one right under the other,
stand beside the tester, level with the rules, and it stays in view as
the list scrolls; the
decisions give their trace more room, and the world
map takes two thirds beside its countries.

### Tables

A click on a column's head sorts its table by it, a second click the other
way, a third back to the table's own order. Under a table longer than ten
rows, the pager says where the page stands (*1 to 25 of 137*), has *newer*
and *older*, and picks how many rows a page shows: 10, 25, 50 or 100. The
browser keeps each table's sort and page size.

The decisions and the audit log come a page at a time from the server,
newest first. They have the page size, not the sort.

On a phone a table keeps to the screen. Columns that matter less go, a long
head takes two lines, and a row's actions stand one under the other. A
row of tabs keeps one line, which scrolls sideways with the chosen tab in
view. The
attacks and anomalies of the last week show each row as a block: the kind
and host first, then the sentence, then when it started, how long it lasted
and how much, each named. Their heads stay as a row of sort buttons.

*status* shows state as a dot beside its word: green for fine, yellow for a
look (a list that kept its last copy, a worker on another version), red for
down.

The bar over the page says where you are (*configure / hosts*), when it last
updated, and has the shield and *pause*. The shield shows whether tempeh
enforces (gold rim), has stopped (red) or challenges everyone (filled), and
opens the bypass menu ([what it does](changing-things-from-the-dashboard.md#bypass-and-under-attack)).

The page is in the address (`?page=decisions`, `?page=settings&sec=pages`),
so a link or a bookmark opens it. A link from before the decisions had a page
of their own (`?ip=...`) opens them. Each part of the settings fetches only
what it lists.

## The overview

<p align="center">
  <img src="dashboard.png" alt="The dashboard's overview: the sidebar, figures for the window, the traffic chart and the world map with the busiest countries beside it" width="100%" />
</p>

The figures add up the window: 1 h, 6 h, 24 h or [all days](#all-of-it-past-the-retention).
Point at the traffic chart, or focus it and use the arrow keys, and the
figures show that step. Point at a figure to pick out its line, click it to
hide the line. The lower plot, titled *what the rules did*, holds the
requests blocked, tarpitted and challenged, and, dashed, those shadow rules
would have blocked; a chart of counts steps in whole numbers.

### The world map

The map takes half the width and shades each country's dots in gold by its requests in the window, on
a log scale with its steps under it. Beside it stand the busiest countries
with flag, count and share; pointing at one marks it on the map, a click
shows its decisions.

- **Point** at a country for its count and its share of the requests that
  have a country. A click shows its decisions; on a phone the first tap names
  it and the second shows them.
- **Zoom** up to 8 times with the buttons, the wheel (or a trackpad's pinch)
  or two fingers, and drag to move. The larger the map is drawn, the finer
  its grid (2, 1, then half a degree a dot), so small countries keep their
  shape: a maximized map shows the finest at once, and zooming makes its
  dots larger. Out at the whole
  world, the wheel and one finger scroll the page, so the map never traps it.
- **Maximize** with the four corners under the zoom: the map alone, over
  everything, as large as the window lets it be. Escape or the corners
  bring it back. The globe goes back to the whole world.
- **Changes:** a country that sent more since the last update pulses once,
  spread until the next update. Nothing moves for people who ask for
  reduced motion.

*Every country, as a table* under the map lists all of them as text, each a
link to its decisions, and a line names what the map cannot place (Tor, a
code it does not know). The borders are Natural Earth's, with overseas parts
such as French Guiana as their own, and a dot each for countries too small
for a cell.

> [!NOTE]
> The map, the flags and the countries list need [`geoip`](countries-geoip.md#countries-geoip):
> Cloudflare's header, or a country database that `tempeh geoip sync`
> downloads. One host over *all* days has no countries, since the days keep
> them for all hosts only.

### Top lists

<p align="center">
  <img src="dashboard-top.png" alt="Top lists in the dashboard: blocked clients and paths, the rules that matched, networks, hosts and the busiest clients" width="100%" />
</p>

Blocked clients and paths, the rules that matched, networks (ASN), hosts,
the busiest clients and paths, JA4 fingerprints, AI bots and agents, MCP
calls, clients by category and responses. A list with nothing in it is left
out. Each entry is a link: a client, a rule, a network or a path filters the
[decisions](#decisions), and so do an AI bot (with whether its claim held), an
MCP call, a category and a response class (a click on *4xx* shows the
decisions answered with one).

The other panels show [what tempeh saved](#what-tempeh-saved), the
[logins](logins.md#logins) and the routes.

### Arranging the panels

The overview's panels go in the order you put them. Drag one by the grip
before its heading: its heading rides the pointer as a card, and the
other panels make room as it passes them, so the page shows the order it
will have before you let go. Escape calls it off. Or use the keyboard:
space on the grip lifts it, the arrow keys move it, space puts it down and
escape puts it back.

The ⋯ at the end of a panel's heading makes it *half width* or *full
width*, or hides it. On a wide screen (from 1440 pixels) two half wide
panels stand side by side, the map beside the saved traffic, say; on a
narrower one every panel is full width. Hidden panels are listed under the
panels, each with a link that shows it again. All of it is kept in your
browser; *Put the panels back as they were at first* undoes it. With
reduced motion nothing glides.

## Statistics

*statistics* takes the window and the host of the overview and splits
what happened into six tabs. Each has four figures (security five), a chart and its top
lists; the tab is in the address (`?page=statistics&tab=visitors`).

| Tab | Figures | Top lists |
| --- | --- | --- |
| requests | requests, bytes sent, the upstream's shares of 4xx and 5xx | status codes, paths, paths by bytes, content types, HTTP versions |
| visitors | [visits and page views](reporting-and-grafana.md#page-views-and-visits), views a visit, bots' views | pages, referrers, browsers, systems, devices |
| performance | the upstream's p50, p95, p99 and mean | the upstream's status codes |
| security | blocked, challenged, tarpitted, shadow blocks, the share of [TLS post-quantum](post-quantum.md#seeing-it) | blocked clients, paths, countries; rules, bots, networks, key exchanges |
| cache | the share from the cache, its requests and bytes | what it did, its paths and types |
| upstream | answers, no answer, its share, new connections | the upstream's status codes, why it failed |

Under each figure is its line over the window and what changed against
the window before, as long: in percent, or in points for a share. Green
or red says better or worse where one way is better, from a change of
2 % (a tenth of a point for a share), and the sign says which way. The
4xx and 5xx shares are of the upstream's answers, so tempeh's own 403s
are not in them: the security tab counts those.

The minutes that leave the retention are kept once more without their
top lists, about a kilobyte a minute, so 24 h has the 24 h before it.
They live in memory only: after a start, a rollout's too, the window
before is not all there for a while, and the figure says so instead of
a change. *all* has none.

On requests, performance and upstream, a table lists the ten busiest
[endpoints](reporting-and-grafana.md#endpoints) the upstream or the
cache answered: method and route (`/api/items/:id` for every item),
the requests with their line over the window, p50 and p95, and the
shares answered 4xx, 5xx or not at all, and from the cache. A click on
a column head sorts by it, so the slowest or the most failing are on
top.

Point at the chart, or focus it and use the arrow keys, and the figures
show that step. Lines that share a row stay apart with color blindness
too: 4xx blue by 5xx red, the percentiles one hue from dark (p50) to
light (p99).

## Decisions

<p align="center">
  <img src="dashboard-decisions.png" alt="The decisions page filtered to blocked requests, each row with its client's flag, and the trace of one decision beside the list" width="100%" />
</p>

The latest decisions, 25 a page, each with its client's country flag. Click
one for its trace, the same one `tempeh ctl why` prints, with buttons to copy
the command or the whole trace. Its end says how long tempeh took, and for
a request sent upstream what the upstream took to answer (with the
connection opened for it, if one was) or why it gave none.

**The headers.** The trace lists the request's headers in the order the
client sent them, but only those worth a look: the ones everyday browsers
send (`accept*`, `sec-fetch-*`, `sec-ch-ua*`, `cache-control` and the like)
wait behind *show all*, as does the rest of a long value. A header that
`events.redact_headers` or a secret's name hides says *hidden*, and
`cookie` shows the cookies' names only: the trace shows what the decision
kept, nothing more. A click on a value finds the decisions with it
([`headers.<name>:`](#searching-decisions)).

**A rule from a decision.** In the trace, click the values the rule should
match (client, network, country, host, path, method, user agent, JA4,
category, bot, swarm, MCP endpoint), pick block, challenge, tarpit or allow,
then test it or add it in shadow.

**An exception from a decision.** Beside each rule that matched, *except
here* (operators) offers what the request had (host, route or path,
network, address) as the pieces of an [exception](policies-cel.md#exceptions),
host and route or path picked. The condition they make can be edited, a
note says why, and before you add it the panel says how many of the
decisions in memory where the rule matched it would take, with examples
of both. Under *Rules* each exception has *remove*.

**What a JA4 says.** The ? beside a JA4 (in the trace, under *Bans*, on
each row of the JA4 top list and of an anomaly's evidence) opens what that
one tells: the code taken apart into transport, TLS version, server name,
how many ciphers and extensions, and the first protocol, and what its parts
suggest. A hello to an address without a name, or without a protocol for
after it, is more often a script's; TLS 1.3 with a name, HTTP/2 and many
ciphers is how browsers say hello, and the tools that copy them. It says
what it cannot tell too, since thousands of visitors share a browser's. The
? beside the list's title says what a JA4 is. In a trace it also says when the
handshake does not fit the browser the User-Agent names.

**Columns.** The menu at the right of the search switches status, host,
category, bot score, cost, JA4 and worker on, and time, score, client,
request and reason off (without the request, the action picks the row).
Columns that don't fit the window's width are left out, the least useful
first and the time last, and the menu says which.

### Filters and search

A click on a value, in the top lists or in a trace, filters the decisions.
Each filter stands as a pill under the search field, with its own button to
take it away.

The search field takes a query in Lucene's syntax ([below](#searching-decisions))
and searches everything in memory, not just the page shown. <kbd>/</kbd>
jumps to it.

- **Suggestions:** as you type it offers the fields, and after a field's
  colon the values the page has seen; the arrow keys and Enter pick one. An
  empty field offers your last searches, kept in this browser.
- **Help:** *syntax* under the field opens examples and the list of fields.
- **Count:** under the field stands how many decisions in memory match.
  With `events.history` set, a button searches [the log
  system](log-shipping-syslog-gelf-loki.md#older-decisions-from-the-log-system) for older ones.
- **Time:** the clock beside the search picks the time the list shows:
  the last 15 minutes to 30 days, which move with the clock, or from and
  to on this browser's clock. It stands as a pill like the other filters,
  and stays when a click picks another client or rule. In a decision's
  trace, *±5 min* shows what else happened around it.
  ([More](#times))
- **Mistakes:** a query that does not read says why. One still being typed
  (`country:`, a trailing `AND`, an open quote) waits for Enter and says what
  it lacks; the list waits too.

What the query found is underlined in the rows.

### This filter

Any filter opens *This filter* below the list: what those decisions add up
to, whichever tab the list is on. For a client or a network it shows the
busiest and blocked paths, rules, hosts, user agents and responses; for a
path, who hits it.

A click there narrows the filter (this client on that path). When it comes
down to one country or network, that stands above the lists, and a click
there widens the filter, from a client to its whole network.

It covers what is in memory: `events.ring` decisions (10 000) over all
clients, and it says how far back that reaches. For counts over a longer
time, use the top lists. A search, a summary, an attack's or an
anomaly's details read a copy of that memory: however long they take,
they keep no request waiting to be recorded.

### Refreshing

New decisions slide in as they come, within a second, while the page
holds its live stream ([Live updates](#live-updates)); the rest of it
refreshes every 15 seconds. Everything changes in place: lines and figures
move to the new values. While the pointer is on the list
they wait behind a button, so a row does not move under it. A page further
back stays where it is.

## Live updates

A change shows on every open dashboard at once, without a reload: one made
on another dashboard, by `tempeh ctl` or the admin API, on another worker
(through Redis or the files), in tempeh.yaml, or by tempeh itself (a repeat
offender banned, a list fetched). So do new decisions: the list, the
totals, the charts, the tops and the map follow within a second. The rest
of the page (swarms, costs, the settings) refreshes every 15 seconds.

The page holds `GET /api/stream` open: Server-Sent Events that say only
*what* changed (`config`, `rules`, `bans`, `hosts`, `lists`, `decisions`,
...), never what it is now. The page then fetches it from the endpoints it reads anyway, where
roles and `privacy.addresses` apply as ever. Only admins hear of `tokens`
and `secrets`.

- tempeh looks for changes once a second while a dashboard listens, so a
  burst (bans during an attack, a flood of decisions) is one fetch a second
  at most. New decisions alone fetch only the list (with what a filtered
  list adds up to) and the figures. The dashboard's own requests, when
  tempeh forwards its host, are no news to it.
- The streams are bounded: 64 in all, 16 a person. Past that the page polls.
- A stream sends a comment line every 25 seconds, so proxies keep it open,
  and ends with its sign-in.
- *Pause* closes the stream too. The bar says *live* while it is open.

> [!TIP]
> A proxy in front must pass the stream through unbuffered. tempeh asks
> nginx for that with `X-Accel-Buffering: no`.

## Language

The dashboard speaks English, German, Spanish, French and Chinese
(simplified), and so do its sign-in and the consent page for MCP
clients. A browser gets the first of them it lists in `Accept-Language`,
by its weight; one that asks for Chinese in its traditional script
(`zh-TW`, `zh-Hant`) gets the next language it lists, or English. The
account at the sidebar's foot changes it (a click on the language shown
lists the others), and the browser keeps the choice in the `tempeh-lang` cookie.
Numbers and dates are written in the language shown, in the browser's own
variant of it where it lists one (`en-GB`, `de-AT`).

Some things stay English in every language: rule titles, log and search
fields, the search syntax, config keys and these docs. They are what you
type and what other tools show, so one name for each works everywhere.
Actions, modes and client categories show translated (*blockiert*,
*bloqueado*), but the search takes their value as tempeh records it:
`action:block`.

## Icons and link previews

The dashboard has an icon for tabs, bookmarks and home screens
(`favicon.ico`, an SVG and `apple-touch-icon.png`). A link to it pasted into
a chat shows a preview with its name and logo. The Open Graph tags carry the
image's full address: from `oidc.redirect_url` with a sign-in, otherwise from
the request's host (`https` when `X-Forwarded-Proto` says so). A login proxy
in front answers the chat app with its own page instead.

## Hosts, restarts and workers

**One app at a time.** When tempeh protects several sites, the host picker
over the overview, the decisions and the bots switches them to one of them:
figures, charts, decisions and top lists. Type a few letters of a host to
narrow the list, or open all of it with the arrow; Enter takes the
highlighted one, and an emptied field goes back to every host. The "Hosts"
list on the overview does the same.

- **Which hosts get their own stats:** the first `stats.max_hosts` (16)
  seen. A slot is freed after a retention period without traffic. The
  picker counts the requests of each one in the window, and shows what went
  to other hosts in one line.
- **Pinning:** `stats.hosts` pins the list instead. Do that when tempeh is
  the first hop: the `Host` header comes from clients, and a scanner sending
  made-up names would otherwise take the free slots. Behind a reverse proxy
  that only forwards its own `server_name`s, the automatic slots are enough.

```yaml
stats:
  hosts: [app.example.com, shop.example.com]   # optional; default: the first 16 seen
```

**After a restart or an image update** tempeh replays `events.jsonl` (and
the rotated `events.jsonl.1`) from the `/data` volume. Decisions, charts and
top lists come back for the last `stats.retention` (24 h).

- This needs the volume to be kept: `docker compose down -v` deletes it.
- With `events.sample_allowed` below 1, the restored counts of clean
  allowed requests are low by that factor.

**With several workers** every worker's dashboard shows all decisions, and
the trace names the worker that made one. The *status* page lists the workers and
whether they are running, with the clients this worker tracks; the *Swarms*
and *Expensive routes* tables are this worker's too.


## Searching decisions

The dashboard's search field, `q=` of [`GET /v1/events`](reporting-and-grafana.md#admin-api-reference) and
`tempeh ctl events -q` take Lucene's query syntax, the one many log systems
read (Graylog and Kibana among them), with the field names [log
shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki) gives a decision: a query that
finds something here finds the same where log shipping sends decisions.

| Query | Finds |
| --- | --- |
| `sqlmap wp-login` | either word: as in Graylog, OR is the default |
| `sqlmap AND country:CN` | both |
| `action:block AND NOT bot:Googlebot` | `NOT`, or `-` and `!` right before a clause, leaves out |
| `+action:block wp-login` | `+` requires a clause; the others are then optional |
| `"python-requests/2.32"` | a phrase |
| `country:(CN OR RU)` | a field over a group |
| `status:[400 TO 499]`, `status:4xx`, `score:>=50` | a range of numbers; `{ }` leave the ends out, `*` leaves one open |
| `path:/wp-*`, `ua:*curl*` | `*` matches any run of characters within a value, `?` one |
| `_exists_:bot` | the field is set |
| `timestamp:>=now-1h`, `time:2026-11-30` | a time: [below](#times) |

A word without a field is searched for as a part of the request id,
client, network, JA4, host, path and query, user agent, bot and its
operator, swarm, route, MCP endpoint and calls, reason, and the ids and
titles of matched rules: `sqlmap` finds `sqlmap/1.8.2`. A field's value is
the whole value, as Graylog matches fields: `path:/wp-login.php` is that
path, `path:/wp-*` every path that starts so. Neither cares about case.

The fields, with shorter names in brackets: `timestamp` (`time`: when it
was decided, [below](#times)), `request_id` (`id`),
`client_ip` (`ip`: an address, a network such as `203.0.113.0/24`, or a
pattern), `method`, `scheme`, `http_host` (`host`), `path` (as sent, or as
the top lists show it), `query`, `proto`, `status`, `action`, `score`,
`reason`, `shadow_action` (where shadow rules would have done otherwise),
`rules` (`rule`: those that counted), `trusted` (the `allow` rule that decided),
`overruled` (the rules it overruled), `ban`, `category`, `ua_family`, `bot`, `bot_verified`
(`true` or `false`), `country`, `asn` (`24940` or `AS24940`), `backend`,
`proxy` (`cloudflare`, `cloudfront`, `fastly`, `bunny`, or `trusted` for another; see [Behind a CDN](behind-a-cdn.md#in-the-rules)), `proxy_proof` (`ok`, `missing`, `wrong`),
`swarm` (a [swarm](swarms.md#swarms) by its id), `intent_family` and `intent_step` (an agent run's framework and step numbers, `intent_step:[8900 TO 9000]`; see [Agent runs](attacks.md#what-an-attack-is)),
`user_agent` (`ua`), `ja4`, `ja4_r`, `tls_version` (`13` for TLS 1.3), `alpn`,
`tls_group` (the key exchange agreed), `tls_pq` and `tls_pq_offered` (`true` or `false`; see [Post-quantum TLS](post-quantum.md#seeing-it)),
`cipher` (a cipher suite the hello offered, by hex or name), `sni`, `api`, `api_operation` (`op`),
`mcp_endpoint` (`mcp`), `login` (a [login endpoint](logins.md#logins),
as the Logins panel names it), `login_failed` (`true` or `false`),
`login_account`, `login_unusual` (`new_country`, `datacenter`, `tor`, `fast_travel`: see [Unusual logins](logins.md#unusual-logins)), `session` (a [session](logins.md#sessions-after-the-login)
by its id: its requests and the login that started it), `markdown` (what was done with a page an agent asked as Markdown: `converted`, `native`, `not_html`, `too_large`, `unread`, `busy`; see [Markdown for agents](markdown-for-agents.md#seeing-it)), `cache` and `cache_reason` (what the cache did for a request, `hit`, `miss`, `stale` and the like, and why it kept nothing; see [Caching](caching.md#seeing-it)), `content_type` (the media type of the answer, `text/html`), `upstream_ms` (what the upstream took to answer, a number: `upstream_ms:>500`), `upstream_error` (why it gave none: `connect`, `timeout`, `tls`, `closed`, `no_server`, `other`), `node` (`worker`)
and `duration_ms`. Each
[lookup](sigma-rules.md#lookups) turned on adds `lookup_<service>` (`found` or
`not_found`) and `lookup_<service>_<field>`, such as
`lookup_greynoise_classification:malicious`, as log shipping sends them:
the dashboard lists and suggests them only while that service looks
addresses up (not while it is off, nor with `privacy.addresses:
pseudonymize`).
Ranges take `status`, `score`, `asn`, `duration_ms`, a lookup's numbers
and `timestamp`.

A request header is a field by its name: `headers.<name>`, or
`header.<name>`, such as `headers.via:*squid*` or
`_exists_:headers.x-forwarded-for`. Its value is the header as the
decision keeps it: values sent twice are joined by `, `, one that
`events.redact_headers` or a secret's name hides is `[redacted]` (so no
search finds what it held), and `cookie` holds the cookies' names only.
A click on a header's value in a decision's trace searches for it.

Where it parts from Lucene: a slash is a character like any other (there
are no regular expressions), `~` and `^` are too (no fuzzy matches, no
boosts), and a word that is an address or a URL (`2001:db8::1`,
`https://example.com/`) is a word, not a field. A name that is no field
(`contry:CN`) is an error that lists the fields. Mixing `AND` and `OR`
without parentheses follows Lucene's rules, as in Graylog: `a AND b OR c`
requires `a` and leaves `b` and `c` optional, so write `(a AND b) OR c`.
A query is at most 1000 characters, 32 terms and 8 levels of parentheses.

With [pseudonyms](privacy.md#privacy), an address in the query, as `ip:` or as a
word, finds the client by its pseudonym, and a network or a pattern of
addresses is refused, as with `ip=`. Searching [older decisions in the log
system](log-shipping-syslog-gelf-loki.md#older-decisions-from-the-log-system), tempeh passes it the part of
the query it can match itself (`action`, `client_ip`, `status`, `score`,
`country`, `asn`, `shadow_action`, `bot_verified`, and a lookup's marker,
bools, whole numbers and fixed words, as plain values and
ranges): in Graylog's query syntax for Graylog, as a LogQL selector and
label filters for Loki, and as a bool filter for OpenSearch and
Elasticsearch. It is rebuilt from the parsed query rather than passed on
as typed, finds every decision the query matches and maybe more, and
tempeh runs the whole query on what comes back. A [shared link](sharing-a-decision.md#sharing-a-decision)
picked by a query needs one that names decisions: `NOT bot:Googlebot` alone
picks none. Its summary masks the addresses in the query as it masks `ip=`.

### Times

`timestamp` (`time` for short) is when tempeh decided, as GELF and Graylog
name it, so `timestamp:>=now-1h` finds the same there.

| Query | Finds |
| --- | --- |
| `time:>=now-2h` | the last two hours |
| `time:[now-1d TO now-6h]` | from a day ago to six hours ago |
| `time:2026-11-30` | that whole day |
| `time:[2026-11-28 TO 2026-11-30]` | the 28th to the end of the 30th |
| `time:<2026-11-30T14:00` | before 14:00 |
| `time:"2026-11-30 14:05"` | that minute; a space needs quotes, or write `T` |

A relative time is `now`, or `now` minus (or plus) a number of `s`, `m`,
`h`, `d` (24 hours) or `w`. A date is a day (`2026-11-30`), an hour
(`2026-11-30T14`), a minute, a second or finer, with `Z` or an offset
(`+01:00`) if you like. It stands for all of its precision, as
Elasticsearch and Graylog read a date: `<=2026-11-30` takes that day,
`<2026-11-30` ends before it, `[` `]` take the ends and `{` `}` leave them
out. A relative time alone (`time:now-2h`) is a moment, not a stretch of
time, and the search asks for a comparison instead. Comparisons stand on
their own, not inside a field group: write `time:>=now-2h AND
time:<now-1h`, or the range `time:[now-2h TO now-1h}`.

**Zones.** A date without an offset is on the dashboard's clock: it sends
the browser's zone with every search (`tz=Europe/Vienna`). `GET
/v1/events`, `tempeh ctl events -q` and MCP clients read it as UTC unless
`tz=` says otherwise. A day where the clocks change is 23 or 25 hours
long, and a time the clock shows twice that night is the first of them,
as browsers read it.

**In the log system.** Searching older decisions, tempeh sets the log
system's time range to what the filter allows: the time menu's window and
what the query requires of `timestamp`, never a time under `OR` or `NOT`.
A window older than memory finds nothing there, and the list offers the
log system; one that starts after memory's oldest decision asks it
nothing.

**Shared links** can be narrowed to a time but not picked by one, as
every decision of an hour is anyone's. The link's summary names its time
in UTC, as it was when the link was made.

## What tempeh saved

*Saved* adds up what tempeh answered in the upstream's place: requests that
were blocked or tarpitted and never forwarded. Challenges don't count,
because a visitor who solves one comes back and is forwarded after all.

- **The requests are counted.** The bytes are an **estimate**, since a response
  the upstream never sent has no size. tempeh learns what each route usually
  answers. A refused request costs what its route costs, or, for a route
  nobody got through to, what the host answers paths it doesn't know, which
  is what a scanner's guess would get. Until tempeh has seen three such
  answers, also after a restart, the request counts and its bytes don't. With
  `costs.learn: false` only requests are counted.
- **The figures** show the window, the share of what the upstream would have
  sent, and a total since tempeh started counting, over all hosts. It comes
  from the [days](#all-of-it-past-the-retention).
- **What it doesn't say:** the bytes are the upstream's, not your server's.
  tempeh still sends its own short answer, and the request still arrived.
- `/v1/stats` has them per step and in `totals` (`saved_requests`,
  `saved_bytes`, `response_bytes`), and the total over all days in `lifetime`.

## All of it, past the retention

The minute-by-minute stats last for `stats.retention` (24 h). The window *all*
and `/v1/stats?window=all` answer from a tally per day that doesn't expire,
one point per day, or per week past 180 days.

- **Where they are:** a file per day in `stats` next to `state.bans_file`, or
  in `stats.history_dir`. A day takes about 15 KB, and the open day is written
  every minute. Without a volume they go with the container, unless Redis has
  them. Delete the files to start over.
- **What they hold:** the counts of the day, overall and per host, and the top
  lists over all hosts. One host's top lists exist for the retention only.
- **The first days:** on a first start tempeh fills them from everything still
  in the event logs, so *all* begins where those begin.
- **Several workers:** every worker sees every decision, so all of them tally
  the same day. They share the directory, the copy with more requests wins, and
  a worker that joins later finds the days the others left.
- **With `cluster.redis`** closed days also go to the `stats-days` hash: workers
  on other hosts read them, a worker that lost its files gets them back, and
  one that can't reach Redis goes on and catches up.

---

