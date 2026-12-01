# Sharing a decision

Someone writes that they were blocked and quotes the reference from the
blocked page. Find the decision, share it, and send them the link: they
see what happened and why, without the dashboard.

```sh
tempeh ctl share 6c1f0a9e2b7d4410 -note "Your script asked for .env, so it was blocked."
# https://shop.example.com/.tempeh/share/k9Vb2HfQx0LrT7wNpZcA1e
# summary detail, one view, until 2026-11-04 12:13:07 (id 7791c77099404489)
tempeh ctl shares                 # the links that still work, and how often they were opened
tempeh ctl shares rm 7791c77099404489
```

On the dashboard, the share button beside a trace's copy buttons does the
same (with `dashboard.actions`), and *configure* → *access* lists the
links and withdraws them.

| Option | Default | What it does |
|---|---|---|
| `-ttl` | `24h` | how long the link works, at most `share.max_ttl` (7 days) |
| `-views` | `1` | how often it can be opened, up to 100; `0`: as often as wanted until it expires. The dashboard offers once, 3 times, or until it expires |
| `-detail` | `summary` | or `technical` (see [below](#what-the-report-shows)) |
| `-note` | | up to 2000 characters, at the top of the report |
| `-limit` | `10000` | for several decisions: the newest this many, at most 10,000 |

## Several decisions in one link

Filter the decisions (a client, a network, a country, a path, a host, a
bot, an MCP call, a search), and the share button beside the search shares
what the list shows, as one report. It takes every decision the filter
picks in memory, the newest 10,000 at most. A time from the time menu
narrows it but picks nothing alone; the report names it in UTC.

```sh
tempeh ctl share -ip 203.0.113.7 -action block -note "Everything we refused of yours today."
tempeh ctl share -ip 2001:db8:1::/64 -action block      # a whole network: a household behind one prefix
tempeh ctl share -asn 64500 -path /login -limit 20
tempeh ctl share -bot ClaudeBot -verified no -status 4xx
```

The report says once what the decisions have in common: the client, the
rules with how often each applied, and what to do. Then each kind of
request gets a line. Requests with the same site, method and path, status,
result and reasons share one, with how often it came, from when to when,
from how many addresses, and the newest reference.

The most frequent lines come first, so a scanner's thousand tries are one
line. Up to 200 lines are kept, and the report says how many more kinds and
requests there were. The figures at the top count every decision.

## How a shared link works

### Where it opens

The link goes to the site the request went to, at `/.tempeh/share/<token>`,
which every setup already sends to tempeh. It is answered before anything
about the request is judged: the person it is for may well be the client
that was refused, banned or not. Only a kernel block (`tempeh enforce`)
keeps them from it. Nobody opens more than 30 shared-link pages a minute,
or more at once than the per-client cap.

> [!WARNING]
> A link is made only for a site served here. A request to a name tempeh
> does not serve (one that got 421) gets no link: a link to that name would
> go to whoever registered it. With `hosts` empty every name is served, so
> look at the link's name before sending it.

### How long it works

A link opens once by default (see `-views` above), until it expires: after
24 hours by default, at most `share.max_ttl` (7 days). Opening it takes a
click: link previews in chat apps and mail scanners that fetch every link
only see the button, so they do not use it up.

The report is a snapshot. It is made when the link is, and kept as it is:
the link shows no more than was shared, and works after the decision has
left the event log. tempeh keeps only the hash of the token, so the link is
in the answer to whoever made it and nowhere else.

### In a chat preview

The preview shows the open page's heading and message from `pages`
(`share_title`, `share_message`), the site name and the logo, nothing of
the report.

The logo is served at `/.tempeh/share/logo`: tempeh's own as a PNG, or
yours as it is if it is a PNG, JPEG, GIF or WebP. An SVG logo or
`logo: none` gives a preview without an image, since chat apps don't show
SVG.

### What the report shows

With `summary` (the default):

- when, the site, the method and path (query values left out), the status;
- the address with its last part masked (`203.0.113.x`, an IPv6 /48),
  country and network;
- what kind of client, a bot and whether it was verified;
- the rules that applied, in plain words, and what the visitor can do
  about it.

`technical` adds what someone debugging their client needs: the full
address, the query's parameter names, the score and the reason, the
user-agent, the JA4 and ALPN, the bot score, the signals (a user-agent the
TLS handshake does not match, missing browser headers) and the last
minute's counters.

Never in it: headers besides the user-agent, cookies, query values, the
body, rules in shadow, the rules' expressions and thresholds, other
clients and swarms, workers and upstreams.

### The page around the report

The page wears the host's look from `pages` (colors, font, logo, site
name). Its heading, message and button before the report is opened, and
the page for a link that no longer works, are texts in `pages`
(`share_*`), in the visitor's language; the page editor previews them. The
report itself is English. The page has no script, a strict
Content-Security-Policy, `no-store` and `noindex`.

### On record, on every worker

Making and withdrawing a link are in the audit stream like every admin
change; every view is too, with the client that opened it. A token nobody
made counts against the client like a blocked request.

Several workers share the links through the data volume (`shares.json`)
or Redis. With a file, two workers never both show the last view of a
link; across hosts, two views at the same moment may both get it.

```yaml
share:
  enabled: true     # read at startup
  max_ttl: 168h     # the longest a link may work; applies on reload
```

---

