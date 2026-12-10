# Page scripts

A skimmer that steals card numbers does not need the server. A changed
script on a CDN, a tag manager that loads one more, or a line slipped
into the shop's own code, and the checkout page sends what the visitor
types to an address nobody chose. The server and tempeh only see that
page leave, as they always do; the visitor's browser sees what it runs.

With `page_scripts`, tempeh asks a sample of the visitors' browsers what
the pages load: every script they run and every address they send data
to, also what a script loads in turn. It keeps an inventory per host,
and once it knows what a host's pages load, a new origin is flagged on
the dashboard and alerts.

```yaml
page_scripts:
  enabled: true
  # hosts: ["shop.example.com"]   # default: every host tempeh serves
  # sample: 20                    # one HTML page view in 20 asks
  # learn: 168h                   # what comes in the first week is how it is
  # confirm: 3                    # networks that must report an origin
```

Applied on reload. The inventory is on the dashboard under *system* →
*status*, as *Page scripts*.

## How it works

On one HTML page in `sample`, tempeh adds a policy that only reports:

```text
Content-Security-Policy-Report-Only: script-src 'none'; connect-src 'none'; report-uri /.tempeh/csp
```

Nothing is blocked, and the page works as it did. The browser reports
each script the page runs (`script-src`: files, inline scripts, `eval`)
and each address it sends a request to (`connect-src`: `fetch`, XHR,
WebSockets, beacons) to `/.tempeh/csp` on the same origin. All major
browsers send these reports.

| | |
|---|---|
| Asked | on the upstream's HTML answers below 400 to a browser's page view. Not on tempeh's own pages (challenge, waiting room, error pages), which run tempeh's scripts, nor on an answer with `Cache-Control: public` or `s-maxage`, which a shared cache would hand to every visitor with the policy. |
| Beside | a policy of the upstream's stays as it is: a browser checks each policy on its own. |
| The endpoint | `POST /.tempeh/csp` with `application/csp-report`, at most 16 KB. It is tempeh's: never forwarded, also with `page_scripts` off (then 404). |
| Kept | the origin (`https://cdn.example.net`, or `inline`, `eval`, `data`, `blob`), up to five pages it was on and five addresses of it, without their query strings, and how often it was reported, by how many networks, first and last |

## New origins

An origin goes through these states:

| | |
|---|---|
| *too few reports* | fewer than `confirm` networks (/24, /64) reported it yet |
| *learned* | `confirm` networks reported it while the host was learned: the first `learn` after its first report. That is how the site is. |
| *new* | `confirm` networks reported it after that. Flagged, and `notify` alerts (`page_script`). |
| *known* | the host's own origin, or one a person marked known |

An origin that turns up new usually is one of three things: the site
added a script or a service, a script it loads changed and loads another,
or someone put code on the pages. The alert and the dashboard say which
pages it was on and what was loaded. If it is the site's, an operator
marks it *known* on the dashboard (or `POST /v1/pagescripts/known`), and
it is never new again.

An origin that is no one's (a forged report's, or one the pages no longer
load) an operator *forgets*: on the dashboard, or with
`POST /v1/pagescripts/forget` and its `host`, `kind` and `origin`. With
the `host` alone, every origin of the host no one marked known goes. The
host's learning does not start again: an origin reported after is new.
With Redis every worker forgets it too, unless a network reported it
since.

Learning needs visitors: a host with few page views takes longer to show
all it loads, and what a rare page loads may come up new after the
learning. Mark it known once, and it stays so.

## What a report is worth

Anyone can send one. A report is the browser's word, so tempeh lists it
and alerts on it, and never acts on it otherwise: no score, no ban, no
block. To keep forged reports from deciding what is new:

| | |
|---|---|
| Networks | an origin counts only once `confirm` distinct networks reported it, every onion visitor one network. One that a single network reports while the host is learned stays *too few reports*, and comes up new later. |
| Bounds | 60 reports a minute from one client, 1000 origins a host, 500 hosts and 10,000 origins a worker. A full host, or a full worker, makes room for a new origin: the oldest with too few reports goes first, then pending, new and learned ones; a known one never. A full list makes room for a new host: of those with pending origins only, the one reported longest ago |
| Age | a pending or new origin no network reported for 30 days is forgotten, and a host with nothing left; forged ones go, what the pages load is reported again |
| New origins | one network (/24, /64) adds at most 100 new origins an hour, over all hosts: filling a host takes many networks |
| Full | a full host is said on the dashboard, with a button to forget its origins no one marked known, and alerted once a day (`page_script`): forged reports may be filling it |
| Alerts | 5 an hour per host at most; past that, origins are flagged on the dashboard only |
| Sites | a report about a page of another host is dropped |

`confirm` is a bar for one client, not for a botnet: whoever sends from
many networks can still make an origin new, and so an alert. That is a
false alarm, not a hole.

With [Redis](several-hosts-redis.md#several-hosts-redis), the workers keep
one inventory (`pagescripts`): each writes what it saw, read by the
others every minute, and an alert goes out once. What a worker no longer
keeps, it takes out of the inventory too; what no one reported for 30
days any worker takes out. Each worker also keeps
its copy next to the stats (`page-scripts.json`).

What one worker writes there is bounded in bytes too: past 2 MB, it
shares further origins without their pages and URLs, which it still
shows itself. So forged reports with long addresses cannot make the
inventory too large for the others to read.

`GET /v1/pagescripts` (viewer) returns the settings and each host's
inventory. Prometheus has `tempeh_page_scripts_reports_total`,
`tempeh_page_scripts_reports_refused_total`,
`tempeh_page_scripts_flagged_total` and `tempeh_page_scripts_new`.

## Turned off

A deployment that wants no inventory sets `features.page_scripts: false`
in tempeh.yaml (see
[Turning features off](configuration.md#turning-features-off)). Pages then
carry no report-only policy, a report sent anyway is answered 404 and not
taken, so nothing new alerts, and the dashboard and the admin API show
nothing of it. What the inventory holds stays for when it is on again.
