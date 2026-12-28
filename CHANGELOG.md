# Changelog

All notable changes to Tempeh will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Eight [rules for exploits](docs/policies-cel.md#rules-for-exploits) that are attacked now: React2Shell in React's server functions, GeoServer asked for a service under a second name, Grafana led out of its public folder, a .NET object in the ViewState (ONLYOFFICE Workspace), three WordPress plugins (Meta Box, Drag and Drop Multiple File Upload for Contact Form 7, Ninja Forms) and `pearcmd.php` through an include. They block from the start; from tempeh's [rule source](docs/subscribing-to-rules.md#subscribing-to-rules) they come in shadow, unless you trust it in full.

### Fixed

- Ordinary requests with a very long address (from about 16 KB in the path, 24 KB in the query) are no longer refused: a picture or a diagram in the path, a dashboard's state, a token. Seven rules went past their [cost limit](docs/running-it-for-real.md#fail-open) there, which counts as a match: `sensitive-files`, `ai-assistant-files`, `agentic-intent-id`, `agentic-probe-markers`, `agentic-jwt-alg-none`, `php-session-id-malformed` and `nemesiis-path`. What they find is the same, except that `agentic-intent-id` and `agentic-probe-markers` read the first 12,000 characters. Where nginx or another proxy in front of tempeh refuses such addresses, nothing changes.

## [0.55.0] - 2026-12-26

> tempeh writing bans to a list at Cloudflare, Fastly or AWS WAF is new, and so far tested against stand-ins of their APIs, not with an account there. Begin with `edge_push.mode: dry_run`.

### Added

- [Blocking at the CDN](docs/blocking-at-the-cdn.md), second half: with `edge_push.mode: on` tempeh keeps a list at Cloudflare as its bans are, and a rule there refuses the banned addresses before they reach your server. One worker writes, reads the list before every change and counts a change only once the list shows it. Entries whose ban is over come off first; while they cannot, nothing is added. With `mode: off` tempeh takes its entries off again. Read [When the CDN throttles](docs/blocking-at-the-cdn.md#when-the-cdn-throttles) before you turn it on.
- Bans at [Fastly](docs/blocking-at-the-cdn.md#setting-it-up-at-fastly): `edge_push.fastly` keeps an ACL of a CDN service as the bans are, and a VCL snippet refuses them. tempeh keeps one list, at one CDN; `max_entries` is 1000 there unless you set it, as many as an ACL has room for.
- Bans at [AWS WAF](docs/blocking-at-the-cdn.md#setting-it-up-at-aws-waf), for CloudFront and for load balancers: `edge_push.aws_waf` keeps two IP sets, for IPv4 and IPv6, as the bans are, and a rule in the web ACL refuses them. An address there has no comment, so both sets are tempeh's as a whole: it takes over only empty ones with `tempeh` in the name, and takes out what others add. Without `ipv6_set`, bans of IPv6 addresses stay in tempeh as `no_ipv6`. The key is an access key in a file; roles of EC2, ECS and EKS are not taken yet.
- Without [`proxy_proof`](docs/behind-a-cdn.md#prove-it-is-your-account) and `require: true` for every CDN in `trusted_proxies`, only bans a person made are for the list, as anyone with an account at the CDN could get someone else banned there. The others are held back as [`unproven`](docs/blocking-at-the-cdn.md#bans-without-a-proof), also those made before the proof was first seen. tempeh says so at the start and in `tempeh ctl edge-push`.
- Alerts of the kind `edge_push`: people whose ban is over are still refused at the CDN, new bans do not reach it, nobody keeps it, and when it is kept again. On by default; add it if you list `notify.events` yourself.
- Metrics `tempeh_edge_push_listed`, `_waiting`, `_overdue`, `_overdue_seconds` and `_writes_total`.
- The dashboard shows the [bans at the CDN](docs/blocking-at-the-cdn.md#on-the-dashboard): on the *Bans* page whether each is on the list, waits or is held back and why, with what does not go as it should above them, and a row under *System → Status*. `on_list` in `GET /v1/edge-push` and *ON IT* in `tempeh ctl edge-push` say the same.
- `tempeh ctl unban`, `tempeh ctl bypass all` and the dashboard say so when the CDN goes on refusing people for a while.
- [Ready-made images](docs/releases-and-security.md#images) at `ghcr.io/0x3e4/tempeh`, for amd64 and arm64: GitHub builds them for each release and for `main` once the tests have passed. `./setup.sh` takes the name at *Image*.
- Each release has a page under [Releases](https://github.com/0x3e4/tempeh/releases) on GitHub, to be notified of.
- The Dockerfile builds for another architecture without emulating it (`docker build --platform linux/arm64`).
- `./setup.sh` asks behind Cloudflare, Fastly and CloudFront whether banned addresses shall be refused there, and writes `edge_push` as a dry run.
- Seven [rules for exploits](docs/policies-cel.md#rules-for-exploits) that are attacked or published now: NemesIIS without a cookieless token, Next.js middleware that skips itself, Drupal's installer (Fail2Install), WP Rocket, vBulletin2Shell, Webmin's sign-in and JFrog Artifactory's token endpoint. They block from the start, as the others in `policies/exploits.yaml` do.

### Changed

- `known-backdoor` also knows the loader NemesIIS leaves in the memory of IIS.
- `edge_push.min_ttl` is 30 minutes by default, not 10: a dry run hands on fewer bans than before. The list at Cloudflare needs `tempeh` in its name or description.
- Of tempeh's own bans in one IPv6 /48 at most eight are for the list; the others are held back as `crowded`.
- `POST /v1/edge-push/sync` no longer answers 503 while another worker reads the list. Within a minute of the last look, or while Cloudflare has put tempeh off, it answers with that look.
- An entry tempeh did not make is in `look.example`, not in `look.error`.
- A Googlebot whose address is not Google's is [refused](docs/ai-bots-and-agents.md#a-false-googlebot) by the new policy `googlebot-fake`; it passed so far. Where tempeh cannot tell, it still passes. Before the update make sure that every proxy in front of tempeh is in `trusted_proxies`. For rules of your own there is `client.bot_refuted`.
- A browser that asks for a WebSocket and gets a page from the upstream gets a 502: it would not show the page, only a script posing as a browser would.
- After the update every visitor who solved a challenge solves one more, and the visitor cookies start anew, as both are bound to a client in another way. Update the workers of a cluster soon after each other: until then the old and the new ones do not take each other's cookies.
- With [`login.unusual`](docs/logins.md) each account's devices are learned again after the update.
- `tempeh ctl unblock` and `DELETE /v1/blocklist` also lift the ban tempeh made for a repeat offender, and the command names the bans that still cover the address.
- `tempeh ctl ban` refuses what is no address, range, JA4 or swarm id. A mistyped address was banned as a fingerprint nobody has.
- `added` is missing in `GET /v1/bots` for what tempeh.yaml sets, where it was the year 1.

### Fixed

- `notify.events` in tempeh.yaml takes `login_unusual` and `page_script`, as the docs said. tempeh did not start with them.
- Workers whose settings name two lists no longer read both again and again.
- In a new cluster with Redis the workers see each other's decisions. They did not until the first day of statistics was kept, and said nothing of it; a read that fails is now logged.
- A solved [challenge](docs/challenges.md#the-clearance-cookie) lasts for its time. A browser was challenged again with nearly every new connection, as a resumed TLS session changes its JA4, and its WebSockets were refused. A browser that takes up HTTP/3 solves one more, then has both.
- Browsers over HTTP/3 no longer score as [scripts that pose as one](docs/client-signals.md#the-tls-hello) (`ua-tls-mismatch`), nor do their WebSockets, which Chrome's score could block.
- Waiting visitors, and those challenged because everyone is, no longer appear as an [attack](docs/attacks.md), count against their swarm, or are looked up with the reputation services.
- [Endpoints the document lacks](docs/apis-openapi.md#endpoints-the-document-lacks) follow the document as it is now, not as it was when the endpoint was first called.
- A reload no longer says that `login.endpoints` needs a restart when nothing changed.
- `tempeh ctl sigma add - -mode enforce` takes the mode. It was left out without a word when the rule came from standard input.
- tempeh says so when `agent_search.hosts` is set but there is nowhere to keep the indexes.
- `./setup.sh` with Caddy and another HTTPS port than 443: Caddy sends visitors to the port they use.
- On the dashboard, *Rules* and *System → Status* show all of theirs as soon as you open them, not up to 15 seconds later.

## [0.54.0] - 2026-12-23

### Added

- [Rules from the community](docs/subscribing-to-rules.md#rules-from-the-community) (`rule_sources: {sources: [{preset: community}]}`, off by default): rules others contributed by pull request, each read by a person and signed. They run as `community.<id>`, always start in shadow, and can neither let requests through nor lower the score or ask for a report; `trust: full` is refused. The first pack is for WordPress.
- *pass on* beside a rule of your own shows it as a finished file for the community and opens GitHub with it. tempeh sends nothing itself, and a rule that names something of yours gets no such button. Also `tempeh ctl contribute` and `GET /v1/rules/{id}/contribution`.
- `tempeh rules check` checks packs before a pull request, as the check on GitHub does. See [CONTRIBUTING.md](CONTRIBUTING.md).
- The packs of a subscribed source say what they are for, in their publisher's words.

### Changed

- *send* beside a rule is now *pass on*. The rules that can be passed on (`sendable` in `GET /v1/rule-sources`) are listed without a hub too.
- A rule with a `//` comment in its condition is not sent to a hub, and not taken there: YAML can fold the lines after it into the comment, so the rule would do something else than it shows.

## [0.53.0] - 2026-12-22

### Added

- [Rules from the nodes](docs/subscribing-to-rules.md#rules-from-the-nodes) (`rule_hub.inbox`, off by default): one of your tempehs can send a rule of its own up to the one that shares its rules. It shows what goes out first, and sends nothing that names a host, address or secret of its own. At the hub the rule waits until an admin takes it, then it reaches the others like any rule there. On the *Rules* page, with `tempeh ctl rule-sources send` and `tempeh ctl rule-hub show|take|reject`, or through `/v1/rule-hub/inbox`.

## [0.52.0] - 2026-12-22

### Added

- Blocking at the CDN, first half (`edge_push`, off by default): tempeh shows which bans of addresses a list at Cloudflare would hold, so that Cloudflare could refuse those clients at its edge, and which it holds back and why. Held back are bans that touch a trusted proxy, a CDN's own ranges, what `edge_push.never` names or an address the dashboard was used from in the last day, and bans that are short, wide or not public. `mode: dry_run` reads the list and writes nothing. See it with `tempeh ctl edge-push`, `GET /v1/edge-push`, in the status and in the metrics `tempeh_edge_push_*`. See docs/blocking-at-the-cdn.md.
- [Rules shared between your own tempehs](docs/subscribing-to-rules.md#sharing-rules-between-your-own-tempehs) (`rule_hub`): one tempeh publishes your own policy files and the rules added on its dashboard, signed, to your others. Each connects with one connection code, has a token of its own that you can take back, and looks every five minutes. On the *Rules* page, with `tempeh ctl rule-hub`, or through `/v1/rule-hub`.
- A source of [subscribed rules](docs/subscribing-to-rules.md) can have a token (`token_file`, or the one of a connection code) and its own `every`.

### Changed

- `POST /v1/bans` refuses a reason that starts with `agent canary:`, as it already did for `repeat offender:` and `MCP:`: who made a ban is told by it.

### Fixed

- A policy directory, or one in it, that cannot be read is reported when the rules load. Its rules were missing without a word.

## [0.51.0] - 2026-12-22

### Added

- [How tempeh compares](docs/comparison.md): tempeh next to CrowdSec, BunkerWeb, SafeLine, Anubis, Coraza with the OWASP CRS, and Cloudflare, with a source for every value, what is free and what is paid, and what the others do better.
- SQL and active HTML in values: `body.sqli`, `body.xss`, `req.sqli` and `req.xss` name the form fields, JSON keys and query parameters whose value libinjection takes for an injection. They hold names, not values, and are in the decision, on the dashboard, in `simulate` and the rule tester. Fields named like a password are not looked at. Four rules in `policies/injection.yaml` make points of them, all in shadow at first: `sql-in-value` (25), `html-in-value` (15), `injection-from-script` (30) and `injection-repeated` (30). A sign, not a filter: see docs/policies-cel.md.

### Changed

- The README shows more at a glance: screenshots, a quick start, the architecture, the highlights and the comparison.

### Fixed

- Documentation: `scripts/demo.sh` and the endpoints of the quick start hold for the example stack; after `setup.sh` the ports are 80 and 443, and it now says so. *What tempeh is not* names the few rules that do read markers in a body.
- The documentation image builds from a checkout on Windows: with `mkdocs.yml` in CRLF it failed with *is not in mkdocs.yml's nav*. The repository now checks out with LF on every machine (`.gitattributes`), so scripts and rule files go into the images as they are committed.

## [0.50.1] - 2026-12-22

### Fixed

- Dashboard charts: *challenged* and *shadow rules would have blocked* were two grey broken lines nobody could tell apart, so the figures under the cursor seemed not to match the chart. Each line of *what the rules did* now has a colour of its own, told apart with colour blindness too, and only the shadow rules' is dashed. Pointing at a figure picks out its line.
- Statistics: a large figure no longer breaks in the middle of its digits.

## [0.50.0] - 2026-12-22

### Added

- Subscribed rules (`rule_sources`): tempeh takes policy rules by itself, its own (`preset: tempeh`, from this repository) and those anyone publishes as one signed file, every 6 hours by default and for all workers at once. New rules start in shadow; a change to a rule you enforce waits, its new version in shadow beside the one in force, until you take it or keep yours. `trust: full` runs a source's rules as published. Off until a source is named: on the dashboard under *Rules*, with `tempeh ctl rule-sources`, or in tempeh.yaml. A file of the image you edited keeps winning. The alert `rule_source` (on by default) says what came. See docs/subscribing-to-rules.md.
- `tempeh rules keygen`, `sign` and `verify` publish policy files as such a source; `scripts/sign-rules.sh` does it for tempeh's own, in `rules/release.json`.

### Fixed

- `tempeh ctl backup restore <id> all` names the sections it leaves out because they may not be put back. When only those differed, it said the setup was already what the snapshot holds.

### Security

- A restore no longer sets `origin_lock`: which hosts are reached only through the CDN is set only in tempeh.yaml, as `trusted_proxies` and `ja4_header` are. An older or imported snapshot could take the lock off.

## [0.49.0] - 2026-12-22

### Added

- `agentic-artex-ua` (block): the attack framework ARTEX by its name as a word of its own in the User-Agent, whatever the role or version (`Artex`, `Mozilla/5.0 (artex-recon)`, `ArtExVerify/2.1`, `artex-auth-pentest`). With `agentic-framework-ua` it covers the User-Agents of the Emerging Threats signatures of December 2026. Other products (`Cartex/1.0`, `smartex-agent`) and contact addresses are left alone.
- `policies/exploits.yaml`: rules for exploits seen in the wild, each blocking the published requests of one vulnerability until the software is patched. `iis-cookieless-path` (ASP.NET cookieless tokens with a path trick, CVE-2026-105519 and CVE-2026-142748), `nextjs-server-action-rce` (CVE-2026-75604), `vite-dev-server-rce` (CVE-2026-140097), `known-backdoor` (webshells on Citrix NetScaler, the RPC endpoint planted on Vite servers) and `java4shell-poc-ua` (CVE-2026-114938).
- `ai-assistant-files` (block): a request at the web root for the files AI coding assistants keep there, with their tokens and MCP servers (`/.claude/.credentials.json`, `/.mcp.json`, `/.cursor/mcp.json`, …). Deeper paths, as a code browser has them, are left alone.
- `agentic-framework-probes` also blocks the header `X-Cairn-Internal-Token` of the Rabbit/Cairn framework.
- `dashboard.proxy_proof`: a secret the login proxy in front of the dashboard sends with every request, in `X-Dashboard-Proof` or a header you name. Without it a request gets 403, so whoever reaches the dashboard's port past the login, such as another container on its network, no longer gets in as an admin. Two secrets may be valid while you change them. `./setup.sh` offers it, on by default, and makes the secret in `config/dashboard-proof`; a dashboard set up before stays as it is until you set it or run `./setup.sh` again and say yes.

### Changed

- Headers whose name contains `-proof` are redacted in decisions and logs, as those with `token` or `secret` in it are.
- With `dashboard.auth` changed from `proxy` to `oidc` and reloaded, the dashboard answers nobody until tempeh is restarted. Until now it went on believing the login proxy's headers.
- The screenshots in the README and the documentation show the dashboard as it is now: the new logo, the refreshed overview, top lists, decisions, page editor and swarms.
- A new logo: the tempeh block drawn in three dimensions with beans on top, in the same tans and a dark brown outline. It replaces the old one in the README, the documentation, the dashboard and its sign-in, the built-in pages and their previews. The favicon has its own cut with fewer, larger beans, so it still reads at 16px.

### Security

- Multipart bodies: a part could hide from `deny_fields`, `max_fields` and `max_files` where PHP, Go, busboy or Werkzeug read a body differently from tempeh: behind a part without headers or a line like `--boundaryjunk` (tempeh ate the line break before the next boundary), behind a boundary PHP finds after cutting a line at 5120 bytes or Werkzeug after a lone CR, in header lines Werkzeug splits at a CR or reads with a space or another byte before the colon, in a parameter name or value holding a quoted `;`, behind white space after a parameter's `=`, behind a boundary Werkzeug reads otherwise (`%22` in a quoted one, `boundary*`, an unquoted `Xy Z`: every part hid), in a `name*` (RFC 2231) parameter, and after a boundary that ends a CRLF part with LF alone (Go and busboy read on, past `max_form_size`). A boundary now counts only right after a line break and is refused anywhere else, a line that starts with the boundary and goes on is refused (`multipart_boundary`), header lines the parsers read apart are refused (`multipart_header`), and so is a part they would name differently (`multipart_disposition`). Header names are compared in ASCII, as PHP does. A part with `filename*` or of type `application/octet-stream` counts as a file, and the content of an empty `filename=""` or `filename*` as form data, as busboy and Go take them. Folded part headers, which no current client sends, are now refused. What follows the closing boundary is not refused for its form, but a name in it counts as PHP reads it.
- `proxy_lists`: a fetched CDN list was bounded by its number of ranges only, so a list forged on its way could hold thousands of /12s for a CDN built in as single addresses (Bunny) and make most of the IPv4 space a CDN's, which tempeh then never bans, reports or lets an MCP client ban. A list is now also bounded by the addresses it covers, per family: no range more than two bits wider than the CDN's widest built-in one, and no more than four times the addresses built in, plus a /16 or a /32. The same checks apply to the cache at a start, where one CDN's list refused no longer keeps the others' out. A list forged or cut short once also no longer keeps the CDN's own out for ever: how much a list may shrink or grow in one refresh is now measured against the last list and the ranges built in, the shorter for shrinking, the longer for growing.
- MCP acts and proposals: the audit record named the edge's own address (127.0.0.1) as the client when the MCP listener was published through a route of tempeh's own edge, and a CDN's address when the CDN names the visitor in its `client_header`, and logged a warning to put that address in `trusted_proxies`. The request each tool makes in process now carries every header the edge names the client from, so the record names the client that used the token.
- Search for agents: on a site of a thousand pieces or more, a query of a common word and a guessed one (`the zebracode`) answered nothing when the guessed word stood only on pages the client may not read, and ten results when no page held it, as the common word was left out of the score. Where the rarer words find fewer pieces the client may read than asked for, the answer is now scored again with every word and fills up from there, under the same budget of 32 pages judged, and a query of common words only is scored with every one of them, so a guessed word no longer changes which common words count either.
- Request trailers no longer reach the upstream. The rules and the header filter never saw them: an HTTP/2 upstream got a buffered body's trailers with their values, and servers that merge trailers into the headers (older Apache httpd, `MergeTrailers on`) would hand the app an `X-Forwarded-For` or `X-Original-URL` the client sent after the body. Response trailers, as gRPC sends them, still pass.
- A restore no longer sets `ja4_header`: which header names a client's JA4 is set only in tempeh.yaml, as `trusted_proxies` and `proxy_proof` are.
- Connect: the documentation no longer says that every way a Connect client may send its message is read. A unary GET with its message in the query (`base64=1`, `compression=gzip`) reaches the rules only as the query, not decoded; docs/network.md says how to match or refuse it.
- The documentation image and the nginx setup.sh writes run nginx 1.31.11, the example compose file's demo upstream nginx 1.30.9: the December releases, which fix six CVEs (among them a use-after-free while a request body is discarded).

## [0.48.0] - 2026-12-21

### Added

- The dashboard, its sign-in and the consent page for MCP clients speak Spanish, French and simplified Chinese besides English and German. The browser's `Accept-Language` picks the first of them it lists; Chinese in its traditional script is not served. The account menu lists each language by its flag and its own name.

### Changed

- Dashboard: the time and columns menus of the decisions close when the other opens, on a click elsewhere and on Escape; the columns menu tells which columns the width leaves out, the time last. Every host field suggests the hosts tempeh serves. An export to take in is picked by a button that shows the file's name, in the dashboard's language. Numbers and dates follow the dashboard's language. Number fields have no spin arrows, choices in table rows are as tall as the rows' buttons, and the bar at the top no longer lets the page show through.
- Dashboard on a phone: a row of tabs scrolls sideways with the chosen one in view, fields keep 16px text so the phone does not zoom in, and link buttons and switches are at least 24px to tap.
- The account menu shows the language in use and opens the others on a click, instead of listing all five. When the login proxy sends no name, the account shows `dashboard.default_user` as a label, a plain word capitalised (*Dashboard*) and says that changes are recorded under it, not that the proxy named it; `/api/actions` tells the page with `unnamed`.
- Dashboard forms: fields are named by what goes in (*address or JA4*, *what it is for*, *host*), examples in a field start with *e.g.*, and a field that falls back to a value says *default:* before it. A route's certificate choice sits before its button, an event's start and end side by side, and the network form above the hosts with settings of their own. A page's language field suggests the languages tempeh has texts for, by name, and still takes any tag; its texts are edited in the body font, and its preview stays in view while the fields scroll.
- Dashboard while it loads: a section with nothing yet shows a skeleton instead of a bare heading. The traffic chart titles its lower plot *what the rules did*, charts of counts step in whole numbers, the sidebar's foot is shaded while more of the list lies below it, and the cache page leaves out its empty figures while the cache is off. A page the role cannot open says why when it sends you back, and the bots table shows the *set* column only when a category has a rule.
- Dashboard and MCP texts say *every host* throughout, where some said *all hosts*: the host filter, the guard's state, the bypass titles and the tools' descriptions.

### Fixed

- Dashboard charts: the date under the cursor no longer half covers the axis dates beside it (*Dec 17ec 21*); a date it touches is hidden while the cursor is there.

## [0.47.1] - 2026-12-20

### Changed

- The account panel in the dashboard's sidebar shows the role and which of your names gave it, without a list of what the role may do.

### Fixed

- The account panel showed `[object HTMLElement]` in place of the name that gave the role.

## [0.47.0] - 2026-12-19

### Added

- The dashboard's sidebar has your account at its foot, always in sight: your name and role, and on a click what the role lets you do here, which of your names gave it (`group:soc`), the language and *Sign out*. It takes the place of the flags, and signing out moves there from the footer.

### Changed

- A field that offers values in the dashboard (a host, a rule's id, a room) lists them in the page's own list, as the search does, instead of the browser's: typing narrows it, the arrows and Enter take one.

## [0.46.0] - 2026-12-19

### Added

- A click on a rule's hits in the dashboard opens its decisions (`rule:<id>`), on a phone in the line under the rule's title.

### Changed

- The current page in the dashboard's sidebar, and the current integration, are marked by their ground and rim, without a coloured bar.

- The dashboard has a calmer look:
  - Text is set in Inter, which ships with tempeh, and figures, codes and names stay in Martian Mono.
  - The gold-dark colours are refined, with softer corners on controls.
  - The bar at the top stays readable over what scrolls beneath it.
  - The sidebar's groups and pages, and the place shown in the bar at the top, are capitalised (*Monitor*, *Overview*, *MCP*).
  - Buttons, fields, lists and tabs have soft corners and a raised ground, and fields keep a rim that tells them from the page.
  - Menus, suggestions, toasts and the explain dialog float as cards, and statuses and who acted are rounded tags.
  - In tables, figures are a little smaller and lighter beside the words, and a number column's head is set like the others. A word in a column of figures (*no check*) is set in the text's face, and a rule's ID under its title in the monospace of names.
  - Each part of a page is a card, on the overview, in the setup and on the other pages; the decisions list stays on the page beside its card. In a card, wells and buttons stand a step above it and fields sink into it.
  - An overview panel's grip waits in the card's margin and shows when the panel is pointed at, so a heading stands over what it heads.
- The dashboard's sidebar floats beside the page. Folded to its rail, pointing at the rail (or tabbing into it) opens the sidebar over the page for a moment, and the page doesn't move. On a phone the menu slides in from the left over a dimmed page, and a tap beside it or Escape closes it.

## [0.45.0] - 2026-12-19

### Added

- A host's own robots.txt lines (`robots.hosts`, a name or `*.domain`):
  tempeh answers `GET` and `HEAD /robots.txt` itself, once the rules let
  the request through, with the upstream's file and the lines after it
  (`add`) or the lines alone (`replace`). Where `add` can't read the
  upstream's file (5xx, a redirect, no answer) it answers 503, as the
  lines alone would allow what that file may forbid. The bots are held to
  the file tempeh answers (`req.robots`, `robots-txt-ignored`), and the
  search crawls by it; a reload that changes the lines drops every file
  read before. The lines are checked as they load (fields only, a
  `User-agent` line first with `add`, no control characters or line
  separators, 64 KiB). On the dashboard's *Bots* page, *robots.txt* shows
  a host's file as the upstream has it and what tempeh answers in its
  place; an admin adds lines or replaces the file, with a preview, each
  change in the audit log. Admin API: `GET /v1/robots`,
  `GET /v1/robots/{host}`, `POST /v1/robots/preview`, `PUT /v1/robots`,
  `DELETE /v1/robots/hosts/{host}`. What tempeh answers is kept a minute;
  where the upstream's file ends in a group with no rule, an empty
  `Disallow:` ends it before the lines added.

### Changed

- tempeh reads a host's robots.txt (for `req.robots` too) the way a
  crawler's GET through tempeh reaches it: under the upstream's own path
  and `strip_prefix`, with `X-Forwarded-Proto: https` and
  `X-Forwarded-Host`. Before, it asked the upstream's root without them,
  so an upstream with a path, or one that sends plain HTTP on to https,
  left its file unread.

## [0.44.1] - 2026-12-10

### Fixed

- A proposed rule with a line separator (U+2028) or another line break
  but `\n` in it was refused with a message cut after "other than": it
  held a line break itself. It now names the characters and says to write
  them as a CEL escape (`"\u2028"`). `tempeh_propose_rule` tells clients
  that `req.path` is still percent-encoded and what `req.path_decoded`
  and `req.path_normalized` hold, that both keep a backslash, and how to
  match traversal with either separator.
- Dashboard on a phone: the audit log's kinds (all, changes, sign-ins,
  ...) scrolled up and down as well as sideways; now only sideways, and
  a focused kind shows its whole focus ring.
- Dashboard on a phone: a proposal is a block over the width, its rule
  readable whole, and the confirm and reject buttons on the screen. A
  table stacked on a phone is no wider than the screen: a line that never
  wraps ends in an ellipsis.

## [0.44.0] - 2026-12-10

### Added

- `tempeh ctl proof forget <proxy>` (`DELETE /v1/proxy_proof/{proxy}/seen`,
  an admin's, audited): forget that a CDN's proof was seen, for a zone set
  up anew. The status says since when a proof is kept (`seen_since`), and
  `tempeh ctl status` lists each CDN's proof.

### Security

- A CDN's proof once seen is kept (`proofs-seen.json` next to the bans,
  or Redis with `cluster.redis`): `require` holds from the start after a
  restart and on every worker. Before, every restart took the CDN's word
  without the proof again until the first proven request, and on a quiet
  site another customer of the CDN could name any client meanwhile. Kept
  under another header, it does not count.

- `proxy_proof` with `require`: a request with a wrong proof is never
  taken as the CDN's, also before a worker has seen the right one. The
  grace before is for a CDN not set up yet, which sends none; a worker
  with a secret other than the CDN's (a cluster host that made its own)
  saw only wrong ones, never armed, and took everyone's word.

## [0.43.0] - 2026-12-10

### Added

- `trusted_proxies` knows CloudFront and Fastly by name: `cloudfront`
  (the ranges CloudFront reaches origins from) and `fastly`, each with
  its own `proxy_proof`. `proxy_proof.<cdn>.client_header` reads the
  visitor from a header the CDN sets in place of `X-Forwarded-For`;
  `fastly` needs it, as Fastly passes on a visitor's own
  `X-Forwarded-For` over plain HTTP and writes its edge's address after
  the visitor's with shielding. A CDN's own headers (`CF-`,
  `CloudFront-`, `X-Amz-Cf-`, `Fastly-`) that come through another CDN
  are the client's word: `geoip.header` and `ja4_header` do not read
  them, and they do not reach the upstream. Through any CDN, headers that
  tell an app the client or the URL (`True-Client-IP`, `X-Original-URL`,
  `Fastly-Client-IP`) are dropped unless the CDN sets them itself; a
  proxy of your own behind the CDN keeps its `X-Forwarded-Port`,
  `-Prefix`, `-Server` and `-Ssl`.
  `scripts/cdnranges.go` fetches the published ranges before a release,
  checks them and writes them into tempeh (docs "Behind a CDN").
- `trusted_proxies` knows Bunny by name (`bunny`), with its own
  `proxy_proof`; its headers (`CDN-`, but `CDN-Loop`) count only through
  Bunny, and `CDN-` is refused as a proof header. A request with Bunny's
  proof from an address Bunny's list does not know yet has its list
  fetched early; the address counts once the list holds it.
- `proxy_lists`: the list of a CDN whose proof is required is refreshed
  while tempeh runs (`refresh`, 24 hours) and added to the built-in
  ranges, the last good one kept in `cache`. A list is taken over HTTPS
  from the CDN's own host only, and refused with a private or reserved
  range, one too wide, another CDN's address, half or twice as many
  ranges as before, or four times the built-in ones. An address known
  from a fetched list only names the client with the proof, seen yet or
  not, and never takes the place of an address of your own. **System → status**, `ctl status` and `/v1/status`
  (`proxy_lists`) show each list. A fetched address is protected as a
  built-in one is (no ban of tempeh's own, no report, no MCP ban), and a
  restore leaves `proxy_lists` as the file has it.
- `setup.sh` asks for a CDN in front: Cloudflare (with its SSL/TLS mode,
  which decides whether tempeh ends TLS and needs a valid certificate),
  CloudFront, Fastly, Bunny or another by its addresses, and whether a
  proxy of your own stands between. For a CDN tempeh knows by name it
  makes the proof's secret (`config/cdn-proof`, kept on a rerun), writes
  `proxy_proof` with `require: true`, `proxy_lists` and `origin_lock`,
  and says where to set the header in the CDN.
- A default rule, `method-parameter`, blocks a POST whose query, form or
  JSON names `_method` (also as PHP and Rack 2 spell it), which Symfony,
  Laravel and Rails run as the method it names. It ships off, as
  Laravel's own forms send it: turn it on where nothing of yours does.
  It sees the body's first 32 field names only (docs "Network").
- tempeh's own listeners (the MCP listener, the dashboard, the admin API)
  warn in the log when a peer not in `trusted_proxies` sends
  `X-Forwarded-For`, once per listener and peer. A proxy publishing the
  MCP listener without that entry makes all clients one address: one
  budget of 30 token requests a minute, which anyone could use up for
  everyone. The MCP setup docs now say to add the proxy, and what an
  entry such as `127.0.0.1` gives away on the edge.
- `dashboard.roles` entries take a kind: `group:`, `user:`, `email:` or
  `sub:`, and then name only that. An entry without one still names a
  group, a user name or an address alike, so a user who may pick their
  name at the provider could call themselves `tempeh-admins` and get that
  group's role; tempeh now warns of each such entry when it starts and on
  a reload. Sessions and MCP grants from before hold their names without
  kinds: once you write kinds, people sign in again and MCP clients are
  allowed again. Write kinds only once every worker runs this version,
  and take them out before going back: an older tempeh reads
  `group:tempeh-admins` as a plain name anyone could pick.

### Changed

- X-HTTP-Method-Override, X-HTTP-Method and X-Method-Override no longer
  reach the upstream, in any spelling. Laravel, Symfony, Rails, ASP.NET
  and Express run a POST as the method they name, which tempeh's rules,
  routes and API check never judged. `network.method_override: keep`,
  for every host or one, passes them on for a POST and judges the method
  `X-HTTP-Method-Override` names (PUT, PATCH, DELETE, OPTIONS, LINK or
  UNLINK, in one line); anything a framework could read otherwise still
  goes, and gRPC calls and MCP endpoints never keep them. With auth
  requests, which tempeh cannot strip, a request with an override header
  it would not keep is blocked. The network page,
  `tempeh ctl network -method-override` and `PUT /v1/network` set it.
- Role names are compared without case for the letters A to Z only, a
  subject exactly. Before, Unicode's folding let `ſ` stand for `s`.

- The MCP listener (or the dashboard) published through a route of
  tempeh's own takes the client the edge found, with no `trusted_proxies`
  entry for tempeh's own address: it knows the connections the edge
  opened. Before, it needed one, and behind a CDN with `proxy_proof`
  required it still saw every client as the CDN's address. An
  `allow_from` that lists `127.0.0.1` for such a route must list the
  clients now. Upstreams get the client for this in a new header,
  `X-Tempeh-Edge-Client`.

- `timeout.idle` is 10 minutes when neither a route nor its upstream
  sets it: a WebSocket silent that long either way is closed. Before, it
  stayed open for good, holding its connection to the upstream. An app
  whose WebSockets stay silent longer sets an `idle` of its own, up to
  24 hours. `idle: 0s`, which the example tempeh.yaml had as "never", is
  unset too and now means 10 minutes.

### Fixed

- `setup.sh` stopped with "deploy/tempeh.yaml changed" when given a
  certificate folder, as `dir: ""` starts three lines there now. Out of
  answers (input ended) where one is needed, it stops instead of asking
  again for ever.
- Laravel reads a body as JSON when `/json` or `+json` stands anywhere in
  its Content-Type (`text/plain; a=/json`), which tempeh did not inspect.
  Such a body is now inspected as JSON, and a form, upload or XML whose
  Content-Type also names JSON is refused as `content_type` when its body
  starts as a JSON object or array. A field name padded with leading
  spaces, which PHP drops, no longer pushes the name out of `body.fields`.
- Events kept the signed word of an identity proxy in front of tempeh
  (`Cf-Access-Jwt-Assertion`, `X-Goog-Iap-Jwt-Assertion`,
  `X-Amzn-Oidc-Data`): anyone who reads the events could send it on as
  the user it names while it was valid. Headers whose name contains jwt,
  assertion or oidc-data are now redacted, and Netlify's `X-Nf-Sign` and
  Vercel's `X-Vercel-Protection-Bypass` join the default
  `events.redact_headers` (a list of your own replaces it: add them).
- A tab between a body's media type and its parameters
  (`application/xml<TAB>;charset=utf-8`) turned off the inspection of
  forms, uploads and XML: `deny_fields`, the nesting and field limits and
  `allow_xml_dtd` did not apply, while backends that trim the whitespace
  read the body as its type. Any whitespace or character a media type
  cannot hold now ends the type, and leading whitespace of any kind goes.
  Any `multipart/` type is inspected, as Spring, Tomcat and Python parse
  `multipart/mixed` as a form. A multipart boundary that PHP and other
  parsers read differently (a second `boundary=`, one PHP misses or reads
  from another parameter, a space PHP keeps) is refused as
  `multipart_boundary`. The login accounts read from a body follow the
  same reading, and a doubtful boundary counts as ambiguous.
- Without `cluster.redis`, the waiting room kept the queue of every host
  name it was asked for until the restart: under a room for `*.domain`
  or all hosts, names made up for it grew memory without end. A queue
  now goes 24 hours after its last use, as in Redis, and memory keeps at
  most 10,000: past that a tenth goes, those with the fewest waiting and
  inside first, so made-up names go before a room people wait in. A
  queue made again counts on past its old tickets, so they are void,
  never a wait behind places nobody holds. The queues a worker moves each
  second are bounded at 1,000 too, chosen the same way.
- The waiting room's load measure, full at 1,000 hosts, measured no
  new host until one had been unseen for a minute: requests to many
  names kept fresh left a host that went quiet unmeasured when its load
  rose again, and `waiting_room.auto` did not open its room. Now a host
  unseen for a minute makes room, else the one with the fewest answers
  in the window; a host with a request open, an upload waited on
  included, never goes.
- Without `cluster.redis`, the waiting room swept every held place of
  every host once a second for each host it moved, the store locked
  meanwhile; with many rooms open that ran far more often than needed.
  It sweeps once a second, at most 100,000 a time.
- Thresholds saved or removed on the dashboard while a proposal of
  thresholds was being confirmed on the same worker could be written
  over by it, unseen. The two now wait for each other.

## [0.42.0] - 2026-12-10

### Added

- `features` in tempeh.yaml turns whole features off; each is on unless
  set `false`. The first is `waiting_room`: off, no request waits in a
  room (by hand, by load, by event or per path), a room left open waives
  no rule nor stands in for a wider attack mode, and the dashboard, the
  admin API, the MCP tools and `tempeh ctl` show nothing of it. Proposed
  room events wait until it is on again. Set only by hand, applied on
  reload.
- `features.cache: false` turns the response cache off: no request is
  answered from it or kept, what it kept is dropped on the reload, and
  its page, its statistics tab, `/v1/cache`, purges and
  `tempeh_purge_cache` are gone until it is on again.
- `features.markdown`, `features.agent_search` and
  `features.page_scripts` turn the agent features off: no page as
  Markdown; no `/.well-known/search`, no link to it and no crawl (the
  indexes stay on disk); no report-only policy on pages and no report
  taken. Their columns, blocks and admin API endpoints are gone while
  off.

### Fixed

- A search crawl under way stops when its host is let go of
  (`agent_search.hosts`, or the feature turned off), and writes no
  index; it used to run to its end, up to `max_pages` fetches.

## [0.41.0] - 2026-12-09

### Changed

- `/.well-known/search` answers give no score any more, in Markdown or
  JSON: BM25 reckons it over the whole site, pages the asker may not
  read too. Results still come best first.

### Fixed

- An MCP client could not be allowed to act or propose: the 401
  challenge named only `tempeh:read`, so clients such as Claude asked
  for that alone, and a grant to read never lists the tools it could
  step up from. The challenge now names every scope offered; the
  consent page still lets the person tick only what the client may do.
- Connect streaming calls compressed with `Connect-Content-Encoding`,
  and gRPC-Web bodies sent as base64 text (`application/grpc-web-text`),
  reached the upstream with their messages unread by the rules on
  `body.text`. tempeh now reads them as the service does: Connect's
  envelopes inflated by `Connect-Content-Encoding`, gRPC-Web text
  base64-decoded first (also in padded pieces), and gRPC-Web's frames
  without their prefixes. Under `Content-Encoding` the rules read the
  messages both as they came and with it undone, for gRPC too. A
  compressed message tempeh cannot read breaks `limits.body` as
  `grpc_encoding`: Connect and gRPC-Web clients that compress with
  another codec than gzip or deflate (`br`, `zstd`) are refused now
  where `limits.body` is enforced. Two `Connect-Content-Encoding`
  headers are refused.
- A change passed on through the config stream in Redis that set a key
  deep inside a section (`dashboard.roles.admin`, `dashboard.listen`,
  `feeds.dir`) or added to a list (`trusted_proxies`, `openapi.apis`)
  skipped the checks a whole section gets, so whoever could write
  tempeh's Redis keys could change file-only and machine settings on
  every worker. Each worker now judges a change by what it does to its
  own file, whatever its path or kind.
- `tempeh_end_bypass` checked this worker's copy of the bypasses and then
  removed the host's entry without looking again, so it could end an
  attack mode or a waiting room a person had just started on another
  worker in the MCP client's place. The removal is now checked again
  under the lock, with what every worker set, as setting one is; with
  Redis, only the entry the check saw is removed.
- *show its decisions* on a proposed wide ban quoted its query twice, so
  it searched for the text `ip:…` instead of the network: it hid the
  traffic the ban would stop and showed decisions that merely carried
  that text. It now shows the decisions from that network or
  fingerprint.
- `/.well-known/search` handed out the text of pages under an OpenAPI
  API that a GET of them is refused for (`api.unknown`,
  `api.violations`): the crawl and the per-client check judged the
  page without the API's say. Both now check it as the GET does.
- A search that kept pages from a client filled its answer only from
  the next few hits, so the number of results told the client whether
  pages it may not read held a word it guessed. The answer now fills up
  from as far down as it takes, up to 32 pages judged; a query counts
  its first 16 words, so a word only on such pages no longer pushes out
  one that finds a page the client may read.
- Forged CSP reports whose page paths and URLs were made of `&` grew
  each origin of the page-scripts inventory to some 15 KB in Redis, as
  JSON wrote six bytes for each `&`. Two workers' inventories then
  outgrew what tempeh reads of Redis at once, and every worker's sync
  failed. Entries are now written byte for byte, and past 2 MB a worker
  shares further origins without their pages and URLs.
- A ban a person made with a reason that began with `MCP: ` or
  `repeat offender: ` read as an MCP client's or as tempeh's own for a
  client's reputation, so `tempeh_unban` could lift it, and the second
  counted towards `state.offender_bans.max_active`. tempeh now refuses
  such a reason, as it does for a bypass.

## [0.40.0] - 2026-12-09

### Added

- `limits.send_timeout` (60 s): a client that takes nothing of an
  answer for that long is cut off. It bounds each write, not the
  answer: a slow download and a stream that waits on its upstream
  between writes go on. Needs a restart.
- MCP proposals (`dashboard.mcp.propose`, off by default): operators
  may let a client propose changes with the new scope `tempeh:propose`.
  Nothing changes until the person who allowed the client confirms it
  on *configure / mcp*. With `dashboard.mcp.four_eyes`, an admin other
  than that person confirms it. A client may propose:
  - a rule's mode (`tempeh_propose_rule_mode`);
  - a new rule (`tempeh_propose_rule`), which starts in shadow, never
    allows, never lowers a score and reports no one; tempeh writes its
    YAML from the tool's arguments, and the dashboard shows it;
  - a stricter setting for a category of bots
    (`tempeh_propose_bot_action`): challenge or block, never less than
    it is;
  - lower thresholds (`tempeh_propose_thresholds`); the tarpit's moves
    only with `tarpit.then: block`, and the dashboard shows what they
    would have changed over the last day;
  - a new waiting-room event for one host (`tempeh_propose_room_event`),
    within the room's numbers;
  - a ban wider than `tempeh_ban` makes (`tempeh_propose_ban`), for at
    most 7 days: a network down to an IPv4 /16 or IPv6 /32 with no
    special-purpose range in it, or a TLS fingerprint no host's visitors
    brought lately. Never a swarm, whose id anyone can send. Confirmed,
    it is the person's ban, which no MCP client lifts.

  All but a rule's mode and a ban take an admin, as on the dashboard.
  The consent page now names every kind a client may propose.
  `tempeh_proposals` tells a client what became of its proposals;
  `tempeh_thresholds` and `tempeh_waiting_rooms` read what they change.
  A proposal waits 30 minutes, is decided once across workers and
  hosts, is checked again when confirmed, and is not made when its
  target changed since or the client was taken back. It is made through
  the dashboard's own handler, as the person who confirmed it, and is
  audited with the client and whom it came from. Admins list and reject
  proposals with `/v1/mcp/proposals`.
- MCP: two more tools that act, for operators who ticked **act**.
  `tempeh_open_waiting_room` opens a host's waiting room for an hour at
  most. It never goes in place of an attack mode, and never over a
  waiting room a person or tempeh opened. `tempeh_purge_cache` drops
  what the cache keeps of one host or a path prefix there, never every
  host or a `*.domain` at once. `tempeh_end_bypass` also closes a waiting
  room an MCP client opened.

### Security

- MCP: whether a client may start attack mode or a waiting room is
  checked again where it is set, under the lock, with what every worker
  set. A person's attack mode started on another worker moments before
  can no longer be taken over. A reason a person gives may no longer
  begin with `MCP: `, which marks what a client started.
- Rules added on the dashboard: an added rule's mode is set before the
  rule goes to the other workers, so none loads it, for a moment or for
  good, in a mode left over from an earlier rule of the same id.
- Waiting room: tempeh, opening a host's waiting room by itself
  (`waiting_room.auto`), took a person's entry named as it is (`tempeh`)
  for its own, and could turn their attack mode into a waiting room. It
  now also asks the mode and its own reason.
- Cache: what slow clients have not read yet counts within the cache's
  bounds. An answer read but not kept holds its part of the fill budget
  until its visitor has it, and an answer pushed out while visitors
  still read it counts within `max_mb` until they are done, so many
  slow readers can no longer hold gigabytes of a worker's memory. A
  successful `POST` drops only what is kept of its own address and
  the answers on their way to it, without a scan of the whole cache
  and without stopping every other fill.
- Markdown for agents: a page that leaves formatting tags open before
  many paragraphs, which the parser would copy into each until the tree
  is thousands of times the page's size, goes as HTML (`too_large`).
  tempeh counts what the parser could copy before it parses.
- Page scripts: a worker holds at most 10,000 origins over all its
  hosts, forged ones pushing out their own kind first. Forged reports
  across many hosts could fill about 1.6 GB and break the workers'
  sync.
- Waiting room: a full memory store of places drops another at random
  for a new one, so one address no longer gets in again and again as
  someone new once a million places are held.
- API: `?tz=` takes a zone only as the zone database spells it, and
  keeps at most 1024, so other spellings of one zone no longer grow the
  cache without bound.
- Waiting room: a visitor's pace no longer opens a host's automatic
  waiting room for everyone, nor keeps it shut. A request counts in
  `in_flight` only until the upstream's answer begins (a WebSocket's
  101 included) or tempeh's own error page takes its place, so one
  that stops reading holds nothing (an HTTP/2 client that opens no
  window), and not while tempeh waits for more of the visitor's body.
  A request the visitor paced (its answer began before all of the body
  came, or tempeh waited more than 50 ms for it) gives no time to
  `latency` or to learned costs, on a cache's hosts too; it pays its
  own time, and the route learns nothing of it. `latency` needs 20
  answers with a time. An answer that began while the body was still
  awaited, or a request the client ended, is not counted as an answer
  at all, so neither can thin the share of failures for `errors`. A
  lone `Upgrade` header no longer takes a request out of the measure.
  Events and statistics leave the wait for the body out of the
  upstream's time.
- Restore: a snapshot puts back no more than the dashboard and the API
  could set, or what tempeh.yaml already has. `upstream` and
  `upstream_allow` are left alone like the machine's other settings. A
  section is refused when the snapshot has a route or backend off the
  route guard that the file has no such one off the guard for, a
  document fetched from a URL the file does not name (`openapi`), other
  `challenge.private_tokens`, or another value at any key named `dir` or
  `file` or ending in `_dir` or `_file` (`dashboard.oidc.client_secret_file`
  and the like). The diff shows such paths unmasked. What only the file
  sets is refused too: `dashboard` (who signs in, and as what),
  `trusted_proxies`, `proxy_proof`, `upstream_health`,
  `upstream_sni_from_host`, `upstream_tls_verify`, and `pages` logos,
  `bots.ranges`, `labyrinth.corpus` and `sigma.sync`. Keys yaml reads
  as numbers (`1:`) and `backend: ""` no longer slip past the route
  guard. An archive is not signed, so one imported from elsewhere could
  point tempeh at the machine's files, its loopback or the cloud's
  metadata, or hand the dashboard to someone else.
- Several hosts: each worker checks a change another worker passes on
  against its own file. A section put back elsewhere that a restore here
  would refuse (this worker's machine settings, a route off the guard),
  a change of a section a restore leaves alone, or a route or backend
  saved in the editor there that keeps off the guard what this file does
  not, is not written; the audit log has it as failed.
- An OpenAPI document fetched from a URL is never fetched from the
  cloud's instance metadata, nor by a redirect there or to a scheme
  other than http(s).
- Privacy Pass issuer directories are fetched from public addresses only,
  over https, a redirect included, and never through `HTTPS_PROXY`.
- gRPC: a call is recognized as gRPC servers recognize it, over any HTTP
  version and with a `Content-Type` such as `application/grpc;x` or in
  upper case. A compressed message sent over HTTP/1.1 or so labeled no
  longer reaches an upstream that speaks HTTP/2 without the rules
  reading it. On a host without `network.grpc`, a call's messages are
  read for the rules decompressed by its `grpc-encoding` too, as are
  those of any request with a `grpc-encoding`, and one tempeh cannot
  read breaks `limits.body` as `grpc_encoding`. Two `grpc-encoding`
  headers are refused, as two `Content-Type` headers are. A body of many
  tiny compressed messages no longer costs a decompressor each.
- Search for agents: an answer holds only pages the client asking may
  read. Each page among the hits is judged for that client as a GET of
  it, with the backend its route takes and nothing counted, and one the
  rules would block, challenge, tarpit or send into the labyrinth is
  left out. The crawl judges a page with its backend too. Before, a client blocked from a page
  by its network or country, or one a page challenged, got its text
  through `/.well-known/search`.
- Waiting room: a path room holds a path under both readings an
  upstream may give `..;` (Tomcat, Jetty and Spring drop `;` parameters
  before the dots) and folds case as a lenient router does (`ſ` as `s`),
  so `/x/..;/checkout/pay` no longer skips the checkout's room.
- MCP: `tempeh_challenge_everyone` no longer puts attack mode for one
  host over a waiting room or attack mode that a person or tempeh
  opened for all hosts or a `*.domain` above it.

### Fixed

- HTTP/3: `tls.pq_offered` reads the hello's groups over QUIC too.
  Every HTTP/3 request had it `false`, ML-KEM agreed or not.

## [0.39.0] - 2026-12-08

### Added

- Network page: *configure → network* on the dashboard shows what
  `network` says for every host and the hosts with their own, with how
  tempeh listens (addresses, IPv4 and IPv6, HTTP/3, the largest request
  body, network error logging, an onion service); admins change it there,
  written into tempeh.yaml. `GET`/`PUT /v1/network`,
  `DELETE /v1/network/hosts/{host}` and `tempeh ctl network` do the same.
  `network.country_header` takes no name where a proxy names the client
  or who signed in (`CF-Connecting-IP`, `X-Original-URL`, `Remote-User`,
  `X-Auth-Request-*` and the like).
- Network: what the upstream is told of the client, each off by default,
  for every host or one under `network.hosts`. `network.country_header`
  names a header for the client's country (`client.country`: `XX` where
  none is known, `T1` for Tor), such as `CF-IPCountry` for an app made
  for Cloudflare. `network.true_client_ip` sends `True-Client-IP`.
  `network.pseudo_ipv4` gives an IPv6 client an IPv4 address of the
  reserved 240.0.0.0/4 by its /64, for apps that keep only IPv4: `add`
  sends it as `X-Tempeh-Pseudo-IPv4`, `overwrite` puts it where the
  address was (`X-Real-IP`, `X-Forwarded-For`, `True-Client-IP`, a
  trusted proxy's `CF-Connecting-IP` and the like) and the address in
  `X-Tempeh-Client-IPv6`. What a client sends under these names, in any
  spelling, never reaches the upstream, a country header any host names
  on every host.

- Network: gRPC, with `network.grpc` for every host or, under
  `network.hosts`, for a host or `*.domain`. A gRPC call (HTTP/2, the
  `Content-Type` `application/grpc`) goes to the upstream over HTTP/2:
  without TLS (h2c) to an `http://` address, over TLS to an `https://` one,
  also with `upstream_sni_from_host`. Its body is not read ahead before
  the rules, so a call that streams both ways gets each answer while it
  still sends; until now such a call waited for `limits.read_timeout` and
  got 408. As each of its first messages comes, the rules judge the call
  again with them as `body.text` (until it is full, eight times at most),
  and the upstream gets a message only once they let it through: a client
  cannot get a body past the rules by labeling its request gRPC. A rate or
  correlation counts a call once, also one that holds only on its
  messages. Compressed messages are judged decompressed (`grpc-encoding`
  gzip or deflate); one tempeh cannot read breaks `limits.body` as
  `grpc_encoding`. An upstream that speaks no HTTP/2 fails such a call
  without counting as failing: no address is left out for it, nor does it
  open the waiting room. What tempeh answers it itself
  (blocked, challenged, rate-limited, the upstream unreachable), and an
  upstream's answer that is no gRPC answer, comes as a gRPC status
  (Trailers-Only) with the request's reference in `grpc-message`; the
  decision keeps the HTTP status. A call counts in a host's load (for
  `waiting_room.auto`) until its answer's headers came. Off by default:
  without it a gRPC call goes on as any request, as before. New page
  [Network](docs/network.md).

## [0.38.0] - 2026-12-08

### Added

- Stats: what answered and who asked, per minute and per day, in
  `/v1/stats`: `status_codes` (the codes as sent), `protocols` (HTTP/1.1,
  HTTP/2, HTTP/3), `content_types` (`html`, `json`, `js`),
  `cache_statuses`, `cached_paths`, `cached_content_types`, `path_bytes`
  (the paths that sent the most bytes), `browsers`, `os` and `devices` as
  the User-Agent says, `user_agents` whole, and `blocked_countries`. A
  decision keeps the media type of its answer in `content_type`, which
  the search finds and log shipping sends.
- Stats: what the upstream took to answer and what it failed, in
  `/v1/stats` as `upstream` for the window and each point: the answers,
  their time to the first byte as `p50_ms`, `p95_ms` and `p99_ms` (from a
  histogram every worker keeps per minute and day, within a tenth of the
  true percentile), the mean, what connections opened for them took and
  their TLS handshakes, and the requests it gave no answer by why
  (`connect`, `timeout`, `tls`, `closed`, `no_server`, `other`); with
  `upstream_status_codes` among the tables. A decision keeps it in
  `upstream`; the search finds `upstream_ms` and `upstream_error`, log
  shipping sends them, and the trace shows them.
- Stats: page views and visits, per minute and per day, in `/v1/stats`
  as `page_views` and `visits` in the totals and each point, with the
  tables `pages` and `referrers` (the hosts visits came from). A page
  view is a `GET` let through and answered with HTML (or `304` to a page
  the browser asks again), loaded as a page (no frame, fetch or prefetch); a visit is one without a `Referer` from
  the same host. They count people's browsers; bots' views are
  `bot_page_views`, without visits.
- Dashboard: a *statistics* page under monitor, with tabs for requests,
  visitors, performance, security, the cache and the upstream: four
  figures each with a sparkline and the change against the window before,
  a chart, and the tab's top lists. `/v1/stats?compare=1` adds that
  window as `previous`; the minutes leaving the retention are kept once
  more without their tables (about a kilobyte a minute), so 24 h compares
  with the 24 h before. Each point has its status classes (`statuses`).
  The 4xx and 5xx shares are those of the upstream's answers, counted
  as `status_4xx` and `status_5xx` in `upstream` by the status it sent
  (a decision keeps it as `upstream.status`): tempeh's own 403s are the
  security tab's. Minutes from before have no classes, so for a window
  after the upgrade the change against the window before reads high.
- Stats: the busiest endpoints (method, host and route, such as
  `GET /api/items/:id`) the upstream or the cache answered, per minute
  and per day, in `/v1/stats` as `endpoints`: requests, 4xx, 5xx, from
  the cache, no answer, p50 and p95 from a latency histogram of their
  own, and the requests of each step. The statistics page lists them on
  requests, performance and upstream, in a table to sort by any column.
- Post-quantum TLS made visible. Where tempeh ends TLS, a decision keeps
  the key exchange agreed (`tls.group`, `X25519MLKEM768` or `x25519`),
  whether it was post-quantum (`tls.pq`) and whether the hello offered a
  post-quantum group (`tls.pq_offered`, from its `supported_groups`). The
  search finds `tls_group`, `tls_pq` and `tls_pq_offered`, log shipping
  sends them, and rules read them. `/v1/stats` counts `tls_pq`,
  `tls_pq_offered` and `tls_classical` in the totals and each point, with
  the table `tls_groups`; the statistics page shows the share post-quantum
  on the security tab and the overview's TLS panel the key exchanges. See
  [Post-quantum TLS](docs/post-quantum.md).
- The TLS of tempeh's own connections: the *status* page lists each one
  that carries data (the upstream addresses, Redis, OIDC, log shipping,
  `events.history`, lookups, AbuseIPDB reports, alerts) with its latest
  handshake's version and key exchange, and marks a classical one.
  `/v1/status` has them as `tls_links`, `/metrics` as
  `tempeh_tls_link_post_quantum`.
- Post-quantum TLS required where you say so. `tls.require_post_quantum`
  names hosts whose clients must agree a post-quantum key exchange (TLS
  1.3 with ML-KEM), over HTTPS and HTTP/3: others are refused in the
  handshake, before their request, and counted in
  `tempeh_tls_post_quantum_refused_total`. A request over a classical
  connection a browser reused from another name gets a 421. The list
  needs `listen.https` and takes no IP addresses. `upstream_post_quantum:
  require`, or `post_quantum` on a route or backend, refuses an https
  upstream that cannot; `prefer` stays the default. The routes and
  backends editors offer it as *key exchange*.
- A warning at the start for a key or token set by hand with fewer than
  32 characters (`challenge.key_file`, `TEMPEH_ADMIN_TOKEN` and the other
  key files): it signs what clients hold and can be guessed offline. The
  post-quantum page tells what tempeh signs and encrypts itself and what
  stays classical.
- MCP: `tempeh_search_history` searches the decisions older than those
  in memory, in the log system `events.history` reads (Graylog, Loki,
  OpenSearch, Elasticsearch), with the query of `tempeh_search_decisions`
  and a cursor, as far back as `max_age`. Offered only with
  `events.history`; 60 searches an hour per client.
- With both `geoip.header` and `geoip.database` set, the database is asked
  as well, and the country it names is kept as `country_db` when the
  header said another (a VPN registered in one country and routed from
  another). The "why" view shows it next to the country.
- Backup and restore. A snapshot keeps tempeh.yaml as it was written and
  the rules added on the dashboard or through the API (`policies_dir`,
  `sigma.custom_dir`), in one archive whose manifest has each file's
  SHA-256; it is read back only whole. Snapshots are made by hand
  (`tempeh ctl backup create [name]`), once a day when the setup changed
  (`backup.daily`), and before every restore; the newest `backup.keep` (14)
  of each automatic kind stay. No secret set on the dashboard goes in (one
  written inline in tempeh.yaml does, with the file), nor bans or other
  state; rule files put in the directories by hand are left alone.
- `tempeh ctl backup show <id>` sets each top-level setting and each rule
  directory against the setup now (same, changed, added, removed), with a
  diff that leaves out what may be secret. `restore <id> [-at A]
  <section>...|all` puts sections back as the snapshot wrote them,
  comments included: tempeh.yaml is checked as it would load, each rule as
  it would compile, a section changed since it was looked at (with `-at`,
  anything) is refused, then what runs now becomes a `before-restore`
  snapshot and tempeh reloads once. A rule put back that was gone comes in
  shadow. The settings of the machine (`listen`, `tls`, `admin`,
  `cluster`, `state`, `events`, `audit`, `logging`, `kernel`, `geoip`,
  `backup`, `policies`, `policies_dir`, `write_config`) are never
  restored, nor a section whose ports or paths in it (`dashboard.listen`,
  `sigma.custom_dir`, ...) the snapshot has otherwise. `GET/POST
  /v1/backups`, `GET/DELETE /v1/backups/{id}`, `POST
  /v1/backups/{id}/restore` (admin).
- Snapshots go elsewhere and come in: `tempeh ctl backup export <id>`
  writes one as an archive, `import <file>` keeps one as an `imported`
  snapshot with where it came from. `export -secrets` seals in the secrets
  set on the dashboard and the API tokens (their hashes), with a
  passphrase from a file or `TEMPEH_BACKUP_PASSPHRASE`: scrypt for the
  key, AES-256-GCM bound to the setup, the snapshot sealed with and the
  time. They are put back only when a restore names `secrets` with the
  passphrase, checked and found to fit before anything is written, over
  those of the same name; the others stay. `GET/POST /v1/backups/{id}/export`,
  `POST /v1/backups/import` (admin, audited).
- The dashboard's *system* → *backups* page, for admins with
  `dashboard.actions`: the snapshots kept, one made by name, one opened
  against the setup now with each differing section ticked and put back,
  its diff folded under it; exports and imports, sealed secrets with
  their passphrase. A restore of what decides where the dashboard's own
  host goes asks for the host typed and is confirmed through the new
  route, or its settings go back within a minute, as the route editor's.
  In English and German.
- Markdown for agents. An AI agent that asks for Markdown (`Accept`
  naming `text/markdown` at least as high as HTML) gets the pages of the
  hosts in `markdown.hosts` (`"*"` for all) as Markdown, once the rules let
  it through: the upstream is asked for the whole page (its own Markdown
  is passed on), and an HTML page of a success, up to 2 MiB, is converted
  by tempeh's own fuzzed converter, a few at once, each within a bound of
  work its size sets (a page nested to cost goes as HTML). The content
  without navigation, page frame, scripts and form controls, nor what the
  page hides from people; links absolute, those to a place on the page as
  text; front matter of the title, description and image; JSON-LD at the
  end. `Vary: Accept` on every page of such a host; a converted one is
  `Cache-Control: private`, so a cache in front that keys a page by its
  URL alone never gives it to a browser, and carries
  `X-Markdown-Tokens`, and a `Content-Signal`
  only when one is set (`markdown.content_signal`, a host's own in
  `content_signals`); the upstream's own wins. The search finds
  `markdown:converted` and the like, log shipping sends `markdown`, and
  `tempeh_markdown_total{outcome}` counts them.
- Search for agents. tempeh crawls the hosts in `agent_search.hosts` from
  the upstream as an anonymous visitor (`tempeh-search` in robots.txt;
  sitemaps, then links on the host breadth first; noindex and nofollow
  followed; `max_pages`, `depth`, `rate`, `every`), keeps their pages as
  Markdown in pieces of about a thousand tokens under their headings,
  and answers `/.well-known/search` (`GET ?q=`, `QUERY` or `POST` with the
  query as the body) with the pieces that match best (BM25), as Markdown
  or JSON, once the rules let the request through; the upstream never
  sees it. The crawl reads only what an anonymous visitor from outside
  may: each fetch is judged by the rules first (a page they would block
  is not read), comes to the upstream from 192.0.2.10 in
  X-Forwarded-For, and follows robots.txt as RFC 9309 has it (one that
  cannot be read stops it). Workers on one data directory crawl a host
  once between them; a crawl that reads nothing waits an hour; an index
  holds 64 MiB of text. Words of writing without spaces are found by
  their pairs of characters, and common words leave a large index cheap
  to search. Pages name the search in a `Link` header, and in their
  front matter when asked as Markdown; the HTML is not touched.
  `GET /v1/agent-search` and `POST /v1/agent-search/{host}/crawl`.
- The dashboard's *hosts* has an *AI agents* block: per host a switch
  for Markdown and one for search, written into `markdown.hosts` and
  `agent_search.hosts` (a host `"*"` or a `*.domain` takes shows which,
  changed in the file), the search's index with its last crawl, and
  *crawl now*. In English and German.
- Caching (`cache.hosts`, off by default). On the hosts named, the
  answers the upstream makes public (`Cache-Control: public` or
  `s-maxage`, with a time) are kept in memory and given to the requests
  the rules let through, as a shared cache does (RFC 9111). Never kept:
  `private`, `no-store`, `no-cache`, an answer that sets a cookie,
  `Vary: *`, a part, an event stream; never answered from it: a request
  with cookies, `Authorization`, an API key or a signed-in proxy's
  `X-Forwarded-User` and the like, or a range, a login, a path that starts
  a session, MCP. What a request says in the Host and the headers an app
  writes its links or routes by (`X-Forwarded-Host`, `-Prefix`, `-Port`,
  `X-Original-URL`, method overrides) keeps its answer apart, so it
  poisons no one else's; a `POST` or the like that succeeds drops what is
  kept of its address. Requests for a page not kept yet go upstream once
  and share its answer; a quarter of `max_mb` bounds what is read at once
  to be kept.
  An answer past its time is asked for again with its validators, given
  while it is (`stale-while-revalidate`), and while the upstream fails
  (`stale-if-error`, else `cache.stale_if_error`, 1h). `Vary` and the
  answer's coding pick the answer for a request. `cache.rules` keep a
  path for a `ttl`, take the cookies off its requests
  (`ignore_cookies`), or `bypass` it. `max_mb` (256) a worker,
  `max_object_mb` (8). Decisions say what the cache did (`cache`,
  `cache_reason`, in the search and log shipping), and Prometheus counts
  it in `tempeh_cache_total{outcome}`, `tempeh_cache_collapsed_total`,
  `tempeh_cache_bytes` and `tempeh_cache_entries`. An answer from the
  cache teaches the cost model nothing and is no load of the upstream.
- The dashboard's *protect* → *cache*: the share of requests answered
  from the cache, and the requests and bytes it spared the upstream over
  time (`/v1/stats`: `cache_requests`, `cached_requests`, `cached_bytes`,
  kept by the minute and the day), what the worker keeps, and a purge.
  `tempeh ctl cache [purge <host>|all [<path prefix>]]` and `GET /v1/cache`,
  `POST /v1/cache/purge` (operator): a purge empties every worker's cache
  of a host, or of the paths under a prefix, through the shared data
  directory or Redis (`cache_purges`), and is kept an hour.
- Waiting rooms for some paths, `waiting_room.rooms`: a checkout, a
  search or a login gets a room of its own, with its own queue, cookie
  and numbers, open while the host's room is, while an event names it
  (`room` in the event) or `always` (on a host name, not a `*.domain`).
  Paths take `*` and a trailing `**` and are matched however they are
  spelled (case, `//`, `\`, dot segments, `;` parameters, escapes, twice
  too). `waiting_room.except` names paths that never
  wait, matched only as written. Decisions say `room.room`; the status,
  `/v1/rooms` and the `tempeh_room_*` gauges (label `room`) list each
  room.
- The rooms for some paths are set, changed (where they stand in the
  list) and taken out under *status* (an admin), with `tempeh ctl
  room-paths` and `PUT`/`DELETE /v1/rooms/paths/{name}`; the paths that
  never wait with `PUT /v1/rooms/except` and `room-paths except`. One an
  event names is not taken out, nor moved to another host. The event form
  offers the rooms by name.
- Waiting rooms set for a time, `waiting_room.events`: for a launch or a
  sale, an event opens a host's room from `start` less `prequeue` to
  `end`, with `active`, `new_per_minute` and `queue` of its own. Before
  `start` nobody new comes in: those who come wait on a page that says
  when the site opens (in its 11 languages: `room_prequeue`,
  `room_shuffle`, `room_opens`). With `shuffle`, the order of everyone
  who came before `start` is drawn at `start` (it needs a `prequeue`),
  the same for every worker through Redis. Set, changed and taken out
  under *status* (an admin), with `tempeh ctl room-events` and
  `PUT`/`DELETE /v1/rooms/events/{name}`;
  `GET /v1/rooms` lists them, and the banner says while one holds a room
  open. Decisions say `room.event`, and `room.state` `prequeue` before the
  start; an app asking JSON is told `prequeue` and `starts_at`.
- The waiting rooms over time, under *status*: the most waiting at once,
  those let in and how long those let in from the queue waited, on
  average, for the window and host picked. `/v1/stats` has
  `room_waiting`, `room_let_in`, `room_turned_away` and
  `room_wait_seconds` per step and in `totals`, kept with the minutes and
  (but the waiting) the days. A visitor counts as let in once, with the
  first request of its place; for every host, the waiting is all rooms
  together, and with Redis the most any worker saw. A decision let in
  from the queue carries how long its ticket waited (`room.waited`).
- `waiting_room.json` (and a host's own, off by default): a client that
  asks for JSON, an app or a page's own script, comes through holding no
  place while there is room, and otherwise waits with a ticket in the
  room's cookie as a browser does, told where it stands:
  `{"waiting_room": {"state", "ticket", "ahead", "waiting",
  "wait_seconds", "retry_seconds", "reference"}}` with `503` and
  `Retry-After`. Set under *status*, with `tempeh ctl wait -json-wait
  on|off` and `json` in `PUT /v1/rooms/settings`. A ticket holder is told
  to ask again in 15 seconds, as its page does.
- How those who wait get in, `waiting_room.queue` (and a host's own):
  `fifo` in the order they came, as before; `random` by lot, each second's
  free places drawn by one worker among those whose page asked lately, so
  coming first or asking more often is no head start; `reject` no queue,
  a page that says to come back (`503`, `Retry-After`) for one who comes
  while the host is full. The
  waiting page says so in its 11 languages, and its Chinese has the room's
  texts now too. Set in the protection menu, under *status*, with `tempeh
  ctl wait -queue` and `queue` in `PUT /v1/rooms/settings`. A queue whose
  pages all stopped asking for `idle` counts as empty: the next visitor
  comes straight in. Waiting-room decisions say `drawing` and `rejected`.
- A waiting room lets visitors in at a pace: `waiting_room.new_per_minute`
  (and a host's own) bounds those let in over any minute, straight in and
  from the queue together, and the queue moves a sixtieth of it a second, so
  a launch or an upstream that just came back is not handed every place at
  once. The minute slides, the workers count together with Redis; a host's
  own `-1` is no bound under a pace for every host. Set in the protection menu, under
  *status*, with `tempeh ctl wait -per-minute` and `new_per_minute` in
  `PUT /v1/rooms/settings`; a number left out there stays as it is, and a
  host's entry may set only one of the two. A worker of an earlier version
  refuses an entry without `active`: update the workers before using it.
- How many visitors a waiting room takes is set on the dashboard: in the
  protection menu before the room opens, and under *status* for every
  host (`active`, `idle`) or a host's own, written into tempeh.yaml
  (`waiting_room.active`, `idle`, `hosts`). `tempeh ctl wait <host> -for 1h
  -active 300`, `PUT /v1/rooms/settings` and
  `DELETE /v1/rooms/settings/hosts/{host}` (admin). A worker of an
  earlier version, on Redis with this one, does not take a host's own
  number: update them together. Two spellings of one host in
  `waiting_room.hosts` are an error now, as in `routes`.
- Each upstream address counts the connections its requests took, opened
  or reused (`tempeh_upstream_connections_total{reused}`), and *status*
  shows the share kept open.
- Pages: `pages.template` picks the layout of every page tempeh shows
  (the challenge, a block, the error pages, the waiting room, a shared
  link): `minimal`, the page as it was and still the default; `split`, a
  big status, the page beside a contact card, a footer below; `panel`, a
  panel in the accent color with the logo and the status, the page beside
  it. Per host too, built in, and as strict as before: no markup, no
  request elsewhere, the same CSP.
- Pages: a contact card for `split` and `panel`, `pages.contact` (`phone`,
  `email`, `link`) with `texts.contact_title`, `contact_message` and
  `contact_hours` (a line each, `Mon–Fri: 9:00–17:00`), translated like
  the other texts; and `pages.footer`, a line at the foot with `{year}`.
  The page editor on the dashboard sets all of it, with a preview.

### Changed

- Dashboard: the waiting rooms have a page of their own under protect,
  *waiting rooms*, with the rooms open, the upstreams' load, the rooms
  over time, the numbers, the rooms set for a time and those for some
  paths; *status* keeps the workers and what they load.
- The waiting room's forms line up in one grid; those for
  an event and a room for some paths fold away until opened, or until
  one is changed.
- The waiting rooms' cookies are no longer sent on to the upstream, as
  tempeh's clearance and visitor cookies are not: `waiting_room.cookie`
  and every cookie named with it and `_`, of rooms taken out too.
- A waiting room's ticket whose turn came while its holder was away (its
  place held 45 seconds, then given on) is void: the holder takes a new
  one, behind the others, instead of coming in later past the room.
- A sticky upstream's cookie (`balance.sticky: cookie`) is added to the
  answer after the cache, so it no longer keeps an answer from being
  kept, and is never given to another visitor.
- golang.org/x/crypto is a direct dependency (scrypt), at v0.59.0 as
  before.

### Fixed

- The dashboard on a phone: in the attacks and anomalies of the last week
  the sentence ran over the next column. They show each row as a block
  now. The backups' actions, the endpoints, the bot categories' choices
  and the room load no longer reach past the screen, a long column head
  takes two lines, a panel's ⋯ stays beside its heading, and the days
  over the week of anomalies no longer run into each other.
- The pre-queue of a waiting room's event (`room_prequeue`,
  `room_shuffle`, `room_opens`) was in the theme's language for every
  visitor: tempeh's translations of it were never used.
- An upstream that refused tempeh's TLS handshake with an alert (no
  common key exchange or version, a name it has no certificate for) was
  counted as `upstream_error:other`, not `tls`.
- Keeping a minute of the stats for the other workers read its tables
  after letting them go: a late decision from another worker counting in
  the same minute at that moment could end the process.
- A path longer than 200 characters, counted in the stats, kept the
  whole of it in memory as long as its minute or day was kept, not only
  the 200 characters counted: a client sending long paths grew the
  memory well past what the tables hold.
- A decision from the event log that a counter could not take (read from
  another worker, or replayed at a start) ended the process, and every
  start that replayed it. It is skipped and logged now.
- Taking the last item out of a list in tempeh.yaml that has another key
  after it (a change from the dashboard or the API) made tempeh fail the
  request instead of writing `[]`.
- A large number in a list item another worker wrote (an event's or a
  room's `active`) stood as `1e+06` in that worker's tempeh.yaml.
- The rules page on 2K, 4K and ultrawide screens (2400 pixels and more):
  the rule tester stood under the thresholds, beside a hole as tall as
  itself, instead of beside the rules. The rules and their thresholds now
  stand on the left, one under the other, and the tester beside both,
  level with the rules. A tester taller than the rules (a long list of
  matches) no longer pushes the thresholds down: what it needs more goes
  below them.
- Backups: *export with the secrets sealed* stood above the passphrase
  field, level with its label, and *export as kept* on a row of its own.
  Both exports now share one row, their buttons on the line of the field.

## [0.37.0] - 2026-12-01

### Added

- Decisions by time. The search takes `timestamp:` (`time:`), as Graylog
  names the field: `timestamp:>=now-1h`, `time:2026-11-30` (the whole day),
  `time:[now-1d TO now-6h]`, `time:<2026-11-30T14:00`. A date stands for
  all of its precision, as Elasticsearch reads one, and is in the zone
  `tz=` names (the dashboard sends the browser's), UTC without it. The
  decisions page has a time menu beside the search (the last 15 minutes
  to 30 days, or from and to), shown as a pill, and a decision's trace
  has *±5 min* for what else happened then. `GET /v1/events`, the summary
  and the history take `time=` and `tz=` too.
- A search of older decisions asks the log system for the time the filter
  takes and no other: `time=` and what the query requires of
  `timestamp:` set the search's time range in Graylog, Loki, OpenSearch
  and Elasticsearch. A time that starts after memory's oldest decision
  asks the log system nothing.
- A shared link can be narrowed to a time; its scope names the moments in
  UTC, fixed when the link is made.
- Page scripts: an operator forgets an origin, or every origin of a host
  no one marked known, on every worker (*forget* on the dashboard,
  `POST /v1/pagescripts/forget`); the host's learning does not start
  again. A full host's inventory is said on the dashboard and alerted once
  a day (`page_script`), as forged reports may be filling it.

### Security

- One network (/24, /64) adds at most 100 new origins an hour to the
  page-scripts inventory, over all hosts: filling a host with forged
  origins takes many networks.

## [0.36.1] - 2026-12-01

### Security

- The list of APIs to edit (`GET /v1/openapi/apis`, the dashboard's *apis*
  page) showed a `spec` URL as tempeh.yaml has it, with its user, password
  and query, to viewers too. It shows it as the status does, without them;
  sent back as shown, it keeps the URL tempeh.yaml has.
- With `thresholds.hosts`, a request another site's page made built
  reputation up to below the block of the host it named, while the
  reputation counts on every host: a page embedding a lax host's URLs got
  its visitors blocked on a stricter host. It builds reputation only to
  below the lowest block of all hosts, and below the reputation that bans
  (`state.offender_bans.penalty`) or drops in the kernel
  (`kernel.escalate_penalty`) where those are lower, which also held
  without hosts of their own.
- The shares of failed logins (`login.swarm_failure_percent`,
  `swarm_long_failure_percent`, `global_failure_percent`,
  `session.login_failure_percent`) counted every attempt, also those tempeh
  answered itself: a rule that refused a swarm's logins lowered the share it
  acted on, so login-swarm, login-swarm-slow and login-pressure, enforced,
  let about half to four in five of a credential-stuffing run through, and
  attack mode or a full waiting room hid a run from them and from
  session-harvest. A share is now of the logins the upstream answered; a
  login tempeh answers itself is an attempt only. A login whose answer
  never came (the upstream failed, the client went) no longer counts as
  failed by its status either.
- Forged CSP reports could grow the workers' shared page-scripts
  inventory in Redis without bound (an origin a worker pushed out of its
  own stayed there), until reading it failed on every worker, and could
  fill a host's inventory for good, after which a real new origin, a
  skimmer, was refused and never flagged. A worker now takes out of the
  shared inventory what it no longer keeps; a pending or new origin no
  network reported for 30 days is forgotten, by every worker, and a host
  with nothing left; a full host makes room for a new origin (the oldest
  with too few reports first, a known one never), and a full list of
  hosts for a new host (one with pending origins only).
- One client could take every place of an open waiting room with requests
  without a cookie, each getting a new place, and keep every real visitor
  queued. An address (IPv6: its /64) now holds one place, as it holds one
  ticket: coming again without its cookie, it gets that place while it is
  in use.
- What a worker notes of the waiting room's visitors (to spare a store
  read for half a minute) kept an entry for everyone let in, also after
  the room closed. Notes older than half a minute go, every half minute.
- A page-script alert put the origin, pages and URLs browsers reported
  into the message as they came, so a forged report could ping a chat's
  everyone or show a link of its own. They are made inert as in every
  other alert, and an origin's host must be a host name (letters, digits,
  dots, dashes) or an address.
- `tempeh_challenge_everyone` could replace a waiting room a person, or
  tempeh by itself, had opened with an MCP client's attack mode, which
  `tempeh_end_bypass` could then end. It is refused, as for a person's
  attack mode.
- A summary link to many decisions showed an address its query named in
  a header field (`headers.x-forwarded-for:203.0.113.7`) in full; it is
  masked as in `client_ip:`, in any field. With pseudonyms, such a term in
  a header that carries addresses is matched by its pseudonym, and a
  network or a pattern there is refused, as for `client_ip:`.
- The OpenAPI check read a `deflate` body as raw DEFLATE, so a zlib one,
  as HTTP defines it, was checked as an empty body and passed an enforced
  schema rule. It reads zlib, else raw DEFLATE, and a body that decodes as
  neither (or a broken gzip one) is `api.body_unchecked`, not empty.
- An upload the client broke off, or sent too slowly, counted as the
  upstream's failure, so a few clients could make `waiting_room.auto`
  open the waiting room. It counts against no upstream, as in the pool's
  health.
- A session started by a login that named several accounts, or hid which
  one the app takes, was credited to the first of the names its client
  chose: with one decoy in every login, `session.client_accounts` and
  `session.swarm_accounts` stayed at 1 for a harvester using many
  accounts' sessions. Such a session has no account and counts as itself,
  also when another worker or a restart reads it from the log.

## [0.36.0] - 2026-11-30

### Added

- The score thresholds on the dashboard: *Rules* has *Thresholds*, what
  runs for everyone, and for an admin where tempeh writes tempeh.yaml a
  form for challenge, tarpit and block. As you type, it says what the rules
  would decide over the last 24 hours' decisions in memory with the new
  values instead of those that run: how many would end differently, from
  what to what, with a link to some of them. Saving writes `thresholds` into
  tempeh.yaml and reloads, every worker with Redis, and goes to the audit
  log. `POST /v1/thresholds/preview` (viewer) and `PUT /v1/thresholds`
  (admin) do the same through the admin API.
- `thresholds.hosts`: hosts with score thresholds of their own, an entry
  setting any of challenge, tarpit and block and the rest as `thresholds`
  says; the closest name decides (an exact one before `*.domain`).
  Everything that went by the thresholds goes by the host's: the decision,
  the shadow view, how much of a client's reputation counts (up to the
  host's block), what a rule holds against the client after the response,
  the cross-site ceiling, the rollout verdicts and what counts as a good
  request for the learned traffic. On the dashboard, *Thresholds* has *for*
  (empty for every host) with the preview counting only that host's
  decisions, and lists the hosts of their own with *change* and *remove*.
  `GET /v1/thresholds`, `PUT /v1/thresholds` with `host`,
  `DELETE /v1/thresholds/hosts/{host}`.

### Fixed

- What tempeh learns as good traffic went by the thresholds tempeh
  started with, also after a reload changed them; it goes by those that
  run now.

## [0.35.0] - 2026-11-30

### Added

- `page_scripts` keeps an inventory of what the sites' pages load: on one
  HTML page view in `sample` (20) of the upstream's, tempeh adds a
  `Content-Security-Policy-Report-Only` with `script-src 'none';
  connect-src 'none'`, and browsers report every script the page runs and
  every address it sends data to, also what a script loads in turn, to
  `/.tempeh/csp`. Nothing is blocked. An origin counts once `confirm` (3)
  networks reported it: during a host's first `learn` (a week) it is
  learned, after that it is new, flagged on the dashboard (*system* →
  *status* → *Page scripts*) and alerted on (`notify` event
  `page_script`, 5 an hour per host at most). An operator marks one
  *known* (`POST /v1/pagescripts/known`); `GET /v1/pagescripts` lists the
  inventory. Reports are bounded (16 KB, 60 a minute per client, 1000
  origins a host, the oldest unconfirmed ones making room) and only kept
  for a page of the host they were sent to. Not on tempeh's own pages nor
  on answers a shared cache may keep. With Redis the workers keep one
  inventory, each writing its own fields, and alert once.
  `tempeh_page_scripts_reports_total`,
  `tempeh_page_scripts_reports_refused_total`,
  `tempeh_page_scripts_flagged_total`, `tempeh_page_scripts_new`.

## [0.34.0] - 2026-11-30

### Added

- A waiting room: `tempeh ctl wait <host> -for 2h`, or *Open the waiting
  room* in the dashboard's protection menu, a third mode beside the
  bypass and challenging everyone (`mode: wait` in `POST /v1/bypass`).
  While it is open, the host takes `waiting_room.active` visitors at once
  (1000, per host under `waiting_room.hosts`); the others get a ticket and
  wait their turn on a page that refreshes itself and says how many are
  ahead and about how long it takes, in the page's languages. A place is
  kept while its visitor is active (`idle`), a place let in is held 45
  seconds for its visitor, an address gets one ticket, and what is no
  browser gets 503 with `Retry-After` while visitors wait. It comes after
  the rules; a request that waits is a challenge by `waiting-room`, with
  `room` in the decision. With Redis every worker keeps one queue per host.
  `tempeh_room_active`, `tempeh_room_capacity`, `tempeh_room_waiting`,
  `tempeh_room_store_failed_total`. `waiting_room.auto` opens it by
  itself when a host's upstream is overloaded (requests at it at once, the
  median time to the first byte, or the share it failed, over the last 30
  seconds), keeps it open while it is and for `for` after, and never
  touches what a person set; `tempeh_host_upstream_in_flight`,
  `_median_seconds` and `_failed_ratio` to pick the thresholds by. The
  banner says how many are inside, waiting and let in a minute while a
  room is open, and *status* has *Waiting rooms and upstream load*
  (`GET /v1/rooms`).

### Changed

- A header's value in a decision's trace looks like the trace's other
  filters, a dotted link. The trace says what a named proxy's proof said
  (`proxy_proof`: its proof holds, no proof, a wrong proof) beside *came
  through*, as a filter too; the proof header itself is a secret and is
  never kept.

## [0.33.0] - 2026-11-30

### Added

- `fast_travel` in `login.unusual`: a login from another country than the
  account's last good one, farther than an airliner flies (1000 km/h) in
  the time between, also when both countries are the account's usual
  ones. tempeh measures the least distance between two countries' land on
  the dashboard's world map (`internal/geo`, made by
  `scripts/countrycells.go`), so neighbours are 0 apart.
  `login.travel_from` and `login.travel_kmh` let rules draw their own
  line, and the trace and the alert say where the last good login was,
  how far and how long before.

## [0.32.0] - 2026-11-30

### Added

- Unusual logins: tempeh learns where each account's good logins come
  from, and once it had a few (`login.unusual.learn`, 3), says when a login
  comes from a country, a data centre or Tor new to the account, before
  the upstream checks the password: `login.unusual` for rules, with
  `login.known_logins`, `login.new_network` and `login.new_device` said
  but not flagged. The session a good unusual login starts carries
  `session.login_unusual`, the alert kind `login_unusual` tells people
  (once an hour per account), the trace says what was new, and *Logins*
  and the search (`login_unusual`) find them. Kept per account pseudonym
  for 90 days, in `login-known.json.gz` and Redis; on by default with login
  endpoints, `login.unusual.enabled: false` turns it off.

- `nel` asks browsers to report what fails on the way to a site (Network
  Error Logging): a name that did not resolve, a certificate swapped on
  the way, a reset or a timeout, also what never reached tempeh. HTML
  answers over HTTPS carry the policy, reports go to `/.tempeh/reports`,
  and *status* shows them by host and kind, with the latest. They are the
  browser's word: checked, bounded, counted, never acted on. With Redis
  the workers keep them together. `GET /v1/nel`,
  `tempeh_nel_reports_total`, `tempeh_nel_reports_refused_total`.

- `onion_location` names a host's onion service: the host's HTML answers
  over HTTPS, tempeh's challenge and blocked pages too, carry
  `Onion-Location` with the same page there, and Tor Browser offers to
  switch, past the exit nodes. Not over plain HTTP, not over the onion
  service itself, never over the upstream's own header.

- A decision's trace on the dashboard lists the request's headers, as the
  decision keeps them (redacted), in the order the client sent them. The
  ones everyday browsers send, and the rest of a long value, wait behind
  *show all*. A click on a value finds the decisions with it.
- The search takes a request header as a field: `headers.<name>` (or
  `header.<name>`), such as `headers.via:*squid*` or
  `_exists_:headers.x-forwarded-for`, as log shipping's `include_headers`
  names them. The search field suggests the headers the decisions on the
  page carried, and their values.

### Changed

- The host picker over the overview, the decisions and the bots is a field
  with a list: typing narrows the hosts to those with the letters typed,
  the arrow opens all of them, busiest first, as before.

### Fixed

- With Redis, the latest AbuseIPDB reports on the dashboard are every
  worker's, each with its node, instead of only those of the worker that
  served the page. They are kept in `report:abuseipdb:latest`; one that
  missed Redis is still listed by its worker.

## [0.31.0] - 2026-11-29

### Added

- The dashboard's *configure / mcp* page shows the MCP servers behind
  tempeh (`mcp.endpoints`): each endpoint's checks, its calls of the last
  24 hours and what it refused lately, with why. Admins add, copy, change
  and take out endpoints there, and switch them between shadow and
  enforce; tempeh writes them into tempeh.yaml. A new one starts in
  shadow, a change keeps the endpoint's place in the list (the first that
  matches wins), only served hosts are taken, and never a whole host. The
  page also shows tempeh's own MCP server as it runs, and the clients
  people allowed, which moved there from *access*. The admin API has
  `GET/POST /v1/mcp/endpoints` and `PUT/DELETE /v1/mcp/endpoints/{name}`.
- Beside each refusal of an MCP endpoint, the dashboard offers to allow
  what was refused: the tool, the method, the origin or the client's
  address, with a click to confirm (`POST /v1/mcp/allow`). Names are taken
  as they are, never as a pattern, a pattern of the deny list is never
  widened, and a client is allowed as its own address, also when the
  decision names it by its pseudonym.
- Admins add, copy, change and take out APIs (`openapi.apis`) on the
  dashboard's *apis* page, written into tempeh.yaml where each stands
  (`GET/POST /v1/openapi/apis`, `PUT/DELETE /v1/openapi/apis/{name}`). The
  document comes from the upstream there (auto, a path, or none); a `spec`
  URL or a `file` stays tempeh.yaml's, and is kept when such an API is
  changed.
- tempeh's pages can look like the site behind them: `pages.from_site`
  (for all hosts or per host) takes `colors`, `font`, `logo` and `name`
  from each host's own start page. tempeh reads it in the background
  through the host's upstream, about once a day, following stylesheets,
  the manifest and icons on the same host only, and keeps the last good
  read in `site-looks.json`. Only checked values reach a page, fitted to a
  contrast of 4.5:1. A host's own settings win over the site's, the site's
  over the settings for all hosts. The page editor shows what was read and
  from where, reads again, and keeps the look as fixed values.
- More bots are verified by what their operators publish: AhrefsBot,
  DuckAssistBot and MistralAI-User by their address lists, Amazonbot by
  the list Amazon shows on a page, and Bytespider by reverse DNS
  (`*.bytedance.com`). Claude-User is verified from Anthropic's documented
  outbound addresses too (`160.79.104.0/21`, `153.61.208.0/20`), where
  Claude's fetches for a person and its MCP tool calls come from; until
  now its own requests went unverified and the `ai-bot-unverified` rule
  could challenge them.
- Slow credential stuffing: a swarm that tries a few accounts every window
  stayed under every count of `login.window`. Each swarm's logins are now
  counted over `login.long_window` as well (default `24h`, in hourly
  buckets, at most `168h`, `0s` turns it off), as
  `login.swarm_long_attempts`, `_failures`, `_accounts` and
  `_failure_percent`. The new rule `login-swarm-slow` (shadow, challenge)
  needs 20 accounts, 50 failures and at least 80% of the swarm's logins
  failing, so people on the same browser, whose logins mostly succeed, stay
  out of it. A restart counts the window back from the event logs. Only the
  swarm gets a long window: one per account would let anyone keep a known
  account's logins suspicious for a day.
- The Configuration page lists the `login` section.
- Sessions after the login: a stuffer that gets in hands the account to a
  harvester that reads it while logged in. The cookies a good login's
  answer sets (16 characters or more, `HttpOnly` first) are now its
  session, and requests that carry one get `session.*`: `known`, `via`,
  `age`, `device_changed` (the User-Agent, or the JA4's protocol, version
  and ciphers, one per transport, so TLS resumption, a WebSocket and
  HTTP/3 after the login are the same browser), `client_changed`,
  `client_accounts`, `swarm_accounts` and `login_failure_percent` (of the
  swarm that logged in). New rules in shadow: `session-moved` (another
  device and another address), `session-many-accounts` (ten accounts from
  one address) and `session-harvest` (many accounts' sessions from a swarm
  whose logins mostly fail). A cookie set anew moves the session (the old
  one counts for another minute), one deleted for its path and domain
  ends it on every worker, and one that two addresses or accounts got
  from a login, or more than three User-Agents or eight addresses carry,
  is none: a load balancer's cookie or a consent cookie. `login.sessions.paths` lists an identity
  provider's callback, whose answer starts the app's session without an
  account and without a login endpoint. tempeh keeps an HMAC of the
  cookie; the account stays in memory, and the event log, log shipping
  (`session`) and the search (`session:<id>`) name the session only. The
  trace shows a request's session with a link to its requests. Other
  workers and a restart take sessions over from the event log.
  `login.sessions.enabled: false` turns it off.
- AbuseIPDB reports are set on the dashboard: the `comment` after the rule's
  title (with what a report then says), and `reports.abuseipdb.rules`.
  *Leave out* stops a rule's reports, and *Set here* lists the entries with
  how many loaded rules each fits. You can add a rule id, a pattern or a
  tag with its categories, or take an entry out.
- An address that does harm but no reported rule caught can be reported to
  AbuseIPDB by hand, with its categories and a line of your own
  (`POST /api/reports/abuseipdb/send`, admins). It goes also in a dry run
  or with reports off, and outside the daily limit. AbuseIPDB's check comes
  first, and only *report anyway* goes over what it says. Addresses on no
  public network, tempeh's protected ones and your own are refused. No
  automatic report of the address follows within the cooldown.

### Changed

- `req.proxy` is `cloudflare` also when a proxy of your own passed the
  request on from Cloudflare (it was `trusted`), and `""` when the proof
  was required and not there. `req.proxy_proof` and the search field
  `proxy_proof` are new.
- A named proxy vouches for one hop of `X-Forwarded-For`: an address of
  Cloudflare's ranges further left (a Worker, a WARP user) is the client,
  where it was skipped as another Cloudflare hop and a Worker could put
  any client before it. `auth.enabled` needs an address of its own proxy
  in `trusted_proxies`; a named range alone no longer does.

### Fixed

- The rule `login-swarm` (shadow) took ten accounts from one swarm in the
  window for stuffing. People on the same browser share a swarm, so a busy
  login page met that with its own users. It now needs five failures and
  at least half of the swarm's logins failing too, read from the new
  `login.swarm_attempts` and `login.swarm_failure_percent`.

### Security

- A named proxy's ranges (`trusted_proxies: [cloudflare]`) are every one of
  its customers': a Cloudflare Worker or another account's zone could reach
  tempeh from them and name any client in `X-Forwarded-For`, and set its
  country and JA4 headers. The new `proxy_proof` has your zone set a header
  with a secret on every request (a Cloudflare Transform Rule); with
  `require`, a request without it is not taken as Cloudflare's: its client
  is the address it came from, those headers are ignored, and `origin_lock`
  refuses it. `require` holds only once a worker has seen the proof, so a
  zone not set up yet does not turn every visitor into a Cloudflare
  address. Without `require` the proof is counted: **system → status**,
  `tempeh_proxy_proof_total` and the decisions' `proxy_proof` say what came
  with it. tempeh takes the header off before the upstream and never keeps
  it. Without `proxy_proof` it warns that the ranges alone are trusted.
- A reverse proxy's questions ([auth](docs/auth-requests-nginx-traefik-caddy.md))
  are taken only from an address listed in `trusted_proxies`, no longer from
  a named proxy's ranges, from which anyone can connect.

## [0.30.5] - 2026-11-29

### Fixed

- The 0.30.4 fix for secrets in `config_diff` covered a changed line only
  when its own key named a secret. The rest of a changed line kept its
  value: the lines of a value written over several (`client_secret: |`),
  a `{...}` value (`headers: {Authorization: Bearer ...}`), a list item
  (a webhook URL with its secret in the path), a comment, a header written
  with capitals (`X-Honeycomb-Team`) and keys such as `key` or `pass`. The
  dashboard writes such lines itself: it rewrites a `notify: {...}` it
  changes as a block, Apprise key and webhook URLs included. A changed
  line now shows its value only when it is a plain `key: value` under a
  key that names no secret and no header, or a list item that is a host,
  an address or a method; a URL shows its host only.
- In a long tempeh.yaml, two edits far apart (a route and a host) listed
  every line between them as changed, so the lines around a change showed
  their values, secrets written there included. The diff now finds the
  edits themselves and shows each with its own two lines around it; a
  change too large to list is told by its size.
- Under `privacy.addresses: pseudonymize`, a shared link's scope still
  kept an address written inside other text without a field: with a port
  (`203.0.113.7:443`, `[2001:db8::7]:443`), in brackets, in a phrase
  (`"from 203.0.113.7"`), in a pattern (`203.0.113.7/*`) or spelled with
  leading zeros. Such a filter is now refused, as it could match nothing
  under pseudonyms; a summary link masks the address inside the text.
- An MCP client allowed while `pseudonymize` was on could ban where it was
  allowed from once the mode was switched off: its grant holds a
  pseudonym, which no address matched any more. It now bans nothing until
  it is allowed again.

## [0.30.4] - 2026-11-28

### Fixed

- The dashboard's `/oauth/authorize` sent signed-in people on by itself
  to any https address an attacker's client metadata document (or
  registration) listed as its redirect_uri, on an error before they
  decided (`prompt=none`, no PKCE): an open redirect from the dashboard's
  origin. Such an error now goes back only on a click, on a page that
  names the host, unless `dashboard.mcp.clients` lists the client.
- A secret written inline in tempeh.yaml next to a line the dashboard
  changed (an OIDC `client_secret` at the end of the file, a log output's
  `Authorization` header) went into the audit log's `config_diff` in clear
  text, and from there to every log output that ships the audit stream:
  the diff carries two unchanged lines around each change, and only URLs
  were redacted. The lines around a change now show their keys only, and
  a changed line whose key names a secret shows its key only, in the
  audit log, tempeh's own log and the route editor's plan.
- Under `privacy.addresses: pseudonymize`, the MCP authorization server
  put raw addresses where the pseudonym belongs: the Apprise alert for a
  code or refresh token used twice, the address a grant was allowed from
  (`mcp-grants.json` or Redis, for the grant's life) and the address of a
  sign-in request waiting for one. The alert and the waiting request now
  carry the pseudonym, and a grant keeps no address: the stable pseudonym
  of the /24 or /48 it was allowed from, so an MCP ban still never covers
  where the person allowed it from, now their whole network.
- Under `privacy.addresses: pseudonymize`, a shared link's scope kept an
  address the operator typed as a single-host prefix (`client_ip:A/32`,
  `A/128`) or as a pattern or network without a field (`A*`, `A/24`), on
  the link's page, in `/v1/shares` and in the audit log. An address
  written as a `/32` or `/128` is now that address, its pseudonym; a
  network or pattern of addresses is refused with or without a field, as
  with `client_ip`. A summary link masks them too.
- A reload that took `dashboard.mcp.listen` away, or moved it, was taken
  up silently: the listener opened at the start kept serving the MCP
  endpoint and its OAuth endpoints until the restart, under whatever was
  left of `dashboard.mcp`, so an `allow_from` removed along with `listen`
  let every address in. The listener now answers 404 to everything while
  `listen` is empty, and the reload names `dashboard.mcp.listen` as
  needing a restart.

## [0.30.3] - 2026-11-28

### Fixed

- The agent canary's bans skipped every guard and bound that repeat
  offenders' bans have. A canary URL, which one refused request gets, was
  good from any address for a day, so a client with many addresses (an
  IPv6 /64) could fill the ban list up to its 50000, after which no
  operator could ban anyone, and a single request could ban a trusted
  proxy, a private address in `kernel.never_escalate` or loopback. A
  canary ban now spares whom an offender ban spares, makes no second ban
  for a client banned already, bans an IPv6 client's /64, and stays within
  `state.offender_bans`' `per_minute` and `max_active`, counted apart from
  the repeat offenders'. Nothing done during a bypass is held against
  anyone, a canary included.
- A canary URL bans only the client it was given to (its address, its /64
  for IPv6). Handed on to a webhook sender, a link previewer or a mail
  scanner, it banned that service's address; such a request is now
  recorded and held against no one.
- A search of the decisions in memory (the dashboard's list and summary,
  `/v1/events`, the MCP search tool), an attack's or an anomaly's details,
  pattern suggestions and a new shared link held the event log while they
  worked on every decision in it, and every request through tempeh waits
  for that log to record its own. A viewer's search with long wildcard
  terms, over decisions a client had filled with fields of kilobytes,
  stalled every site for seconds, up to a minute with the default 10000
  decisions. They now read a copy of the log, taken in a moment, and hold
  nothing up however long they take.
- Telling an agent run's step number (an attack's actor) looks for the
  frameworks' words first and reads the first 2 KB of each part, once per
  decision: on a client's fields of kilobytes it cost milliseconds each
  time, twice for every attack decision.

## [0.30.2] - 2026-11-28

### Fixed

- A request line whose target is neither a path nor an absolute URI with a
  host (`GET x:http://shop.example.com/backup/db.sql`, an opaque URI) got
  past every path rule: the rules judged an empty path, and the upstream,
  sent the target as it came, served the path it names, or a page of
  another site it hosts. tempeh now refuses such a target as a proxy
  request (403, held against the client, shown on the attacks page),
  `hosts` set or not, and keeps it in the event as it was sent. Only
  `OPTIONS *` keeps its `*`. What goes upstream is always the path the
  rules judged.

## [0.30.1] - 2026-11-28

### Fixed

- A rule's evaluation error no longer carries request values into the
  decision. CEL quotes the value it fails on (`ip()` of a header,
  `timestamp()` of a query value, a regular expression made of the
  request), and the error was kept with the event, past what events
  redact: an API key, a token, the body's text, a raw address under
  `privacy.addresses: pseudonymize`. Rules, rule exceptions, `rate.by` and
  route conditions now keep only that they failed (or CEL's message where
  it names kinds only). The rule tester shows the whole message for the
  rule and request pasted there.
- `rate.by` cannot read `body.text`, in no spelling (`.body.text` in a
  comprehension included): a rate keeps its keys in memory, a short one as
  it is.
- `body.text` decodes a form with a stray `%` (or one the 4 KB cut went
  through) value by value, where it left the whole body encoded, so one
  stray escape hid every marker from the rules.
- `body.text` holds a gzip or deflate body decompressed, as an upstream
  that decompresses reads it; compressed, it hid the body from the rules.
- The rule tester says when a rule tested against history reads
  `body.text`, which no recorded request keeps.

## [0.30.0] - 2026-11-28

### Added

- `body.text`: the rules read a request body's first 4 KB as text, a
  form's decoded. A login's password is in it, so tempeh keeps it nowhere:
  not in the decision, the event log, log shipping or the dashboard.
- `agentic-framework-body` (block): the markers AI agent attack frameworks
  put only in request bodies: RedAmon's MCP client name, its zip-slip and
  RCE proofs, Xalgorix's XXE anchors, the accounts they sign up
  (`xalgotest123`, `btai_test_…`).

## [0.29.0] - 2026-11-28

### Changed

- `client.ua_tls_mismatch` now also takes a Firefox User-Agent over another
  TLS stack: Firefox sends no GREASE, but has offered the
  `record_size_limit` extension since version 65, which Go's TLS, OpenSSL
  (curl, Python) and rustls do not. A browser User-Agent over a script's
  TLS, as agent frameworks send through a Go gateway, now scores whichever
  browser it names. Firefox on iOS is WebKit, and judged as Safari.

## [0.28.0] - 2026-11-28

### Added

- The agent canary: what tempeh answers a refused request with carries a
  notice written to AI agents (hidden on the blocked page, at the end of
  the line scripts get), telling them to stop and to confirm at a URL
  under `/.well-known/ai-scope/`. A client that requests it acted on
  text written to an AI agent: 404, a block, and its address banned for
  an hour. The URL is sealed for the refused request, so the decision
  names it. An AI operator's fetcher reading a page for its user, and a
  browser whose request a page made (an image, a link followed), are not
  banned: anyone refused once has such a URL. `agent_canary: {enabled,
  ban}`, on by default.

## [0.27.0] - 2026-11-28

### Added

- `ai-service-probe` (20 points, after the response): a request for an AI
  service the site answered 404, as agent frameworks and scanners look
  for open model APIs, agent builders and MCP servers (`/v1/models`,
  `/api/tags`, `/mcp`, n8n, Dify, Flowise, MLflow, LiteLLM, ComfyUI). A site
  that runs the service answers otherwise, and the rule stays quiet there.
- Attacks: a rule on a refused answer (a probe answered 404, an admin
  login answered 401) makes an attack of its kind, where nothing got past.

## [0.26.0] - 2026-11-28

### Added

- Attacks by agent run: a request that carries the step number an AI
  agent attack framework writes into what it sends (`artex-verify-i8920`)
  joins the run of the same framework whose numbers are close to it, from
  however many addresses. A residential proxy pool that gives every
  request another address no longer scatters such an attack over single
  clients. The card says the steps the run took; the search has
  `intent_family:` and `intent_step:` (`intent_step:[8900 TO 9000]`).

## [0.25.0] - 2026-11-28

### Added

- `policies/agentic-frameworks.yaml`: what more AI agent attack frameworks
  send, read from their public source. `agentic-framework-ua-more` and
  `agentic-framework-probes` block the User-Agents and probe markers of
  BugTraceAI, RedAmon, Xalgorix, T3MP3ST, AntiFox, LuaN1ao, Decepticon and
  Strix (`BugTraceAI/2.5 Security Scanner`, `bugtraceomni7x9z`,
  `XALG0R1XTEST`, `X-Redamon-Ctx`, …); `agentic-framework-stale-ua` gives
  20 points, in shadow, to a browser User-Agent no browser sends.
- `oob-callback-domain` (block): a host under a public out-of-band
  callback service (interactsh's `oast.fun` and siblings, Burp
  Collaborator, dnslog.cn, ceye.io) in the URL or a header, as payloads
  that make the server call out carry one.

## [0.24.0] - 2026-11-28

### Added

- `agentic-intent-id` (block): the intent ID that ARTEX and its forks
  number every step of an attack with, as their model writes it into the
  User-Agent, the path or the query (`artex-verify-i8920`,
  `pentest-i804759`, `i3694canary`), only with one of the frameworks'
  words beside it.
- Proxy requests: a request that asks tempeh to pass it on to another
  site, in absolute form (`GET http://bank.example/`) for a name it does
  not serve or as a `CONNECT`, gets 403 and counts against the client as a
  block does. Agent attack frameworks try it on every server they find.
  The attacks page shows them as a kind of their own, *proxy attempts*,
  one attack an actor with the sites it wanted to reach. An HTTP/1.1
  `CONNECT` is one with `hosts` empty too.

### Fixed

- Attacks: decisions read back from the event log after a restart, and the
  other workers' in a cluster, came without their rules' tags, and their
  attacks were filed under another kind (scripts and bots, or break-in
  attempt). They get the tags of the rules loaded again.

## [0.23.0] - 2026-11-26

### Added

- Exceptions: `rule_exceptions` in tempeh.yaml takes a rule's matches
  where a CEL condition holds, by rule id, a shipped policy rule or a
  Sigma rule alike, with a note that says why. The rule keeps watching
  everywhere else. The decision keeps the match, marked *excepted*, and it
  counts nowhere, the rule's own `rate` included. The rules page, `tempeh
  ctl rules` and `GET /v1/rules` list a rule's exceptions and the matches
  they took; `overruled:<rule id>` finds those decisions.
- An exception from a decision: *except here* beside each rule in a
  decision's trace (operators) offers the request's host, route or path,
  network and address as its pieces, makes the condition, takes a note,
  and says before it is added how many of the decisions in memory where
  the rule matched it would take, with examples. *Remove* under *Rules*
  takes it out. `tempeh ctl except <id> -when … [-test | -rm]` and
  `POST`/`DELETE /v1/rules/{id}/exceptions` do the same. They go into
  tempeh.yaml where it is written, else into the data directory, shared
  over Redis in a cluster.

### Changed

- An `allow` rule overrules: when an enforced one matched, the other rules
  that matched did nothing and count nowhere. They add no score, no hit,
  no count to a `rate` or a Sigma correlation, nothing to the client's
  reputation after the response, no attack and no AbuseIPDB report; the
  decision keeps them, marked *overruled*, and names the allow rule that
  decided (`trusted`). The search has `trusted:` and `overruled:`, and
  `rules:` (like the API's `?rule=`) holds only the rules that counted;
  log shipping sends `trusted` and `overruled` beside `rules`. A Sigma
  rule that sees an attack in every clone of your own git server stays
  quiet there, and keeps watching everyone else. Bind an allow rule to
  what a client cannot choose: what it trusts now leaves nothing behind.

### Fixed

- Attacks: since 0.22.1 a client let through by a solved challenge, a
  verified bot the bots page allows, or an MCP client counted as one an
  allow rule trusted, and its attacks went unseen. Only an allow rule is
  such trust now.
- `tempeh ctl why` shows a bonus as -20, not +-20.

## [0.22.1] - 2026-11-26

### Fixed

- Attacks: what an `allow` rule let through is part of no attack. A git
  client on your own forge, let through by your rule, was a break-in
  that got past when another rule saw an attack in it.

## [0.22.0] - 2026-11-26

### Added

- Attacks: a page that gathers what tempeh refused, and what got past that
  a rule saw, into attacks: one actor (a swarm, a TLS fingerprint, a
  network, a client), one kind (break-in attempt, logins, probing,
  scraping, flood, scripts and bots), one host, until it falls quiet. Each
  says in a sentence who did what where and how it went, with its
  requests over time, the paths, countries and networks, and what the
  same actor did before. What got past comes first, then what is new: a
  path no attack used and visitors do not, a TLS fingerprint never seen, a
  rule's first hit. The shipped rules carry their kind as a tag. `GET
  /v1/attacks`, `tempeh ctl attacks`, the MCP tool `tempeh_attacks`; kept a
  week, in a file and in Redis. The search has `swarm:<id>`.
- When a rule in shadow is ready: for each rule in shadow, tempeh works
  out every decision it matched again as if enforced and keeps the last
  seven days. Under *rules* the column *if enforced* says whether it is
  safe, changes nothing, or would stop visitors or verified bots, and opens
  the week: what it would have stopped, what was stopped anyway, what
  looked like visitors' and from how many clients, the hosts, the newest
  examples, and *enforce*. `tempeh ctl rules` shows the verdict and `GET
  /v1/rules` the week as `if_enforced`. A rule edited starts its week
  over. Kept every hour and as tempeh stops, in a file and in Redis.
- `cloudflare-worker-relay` (30 points, in shadow): a request a Cloudflare
  Worker of another site sent, by the `CF-Worker` header Cloudflare sets
  and the Worker cannot drop. Workers make a cheap proxy that rotates
  through Cloudflare's addresses. A Worker of the request's own site is
  left out, and a decision's trace names the Worker's zone.
- Behind Cloudflare: `trusted_proxies: [cloudflare]` takes its published
  ranges, built in. `origin_lock` names hosts only to be reached through
  `trusted_proxies`: a request for one that comes straight to tempeh,
  round the CDN, gets 403 before any rule, held against no one. `"*"`
  locks every host; a lock on some needs `hosts`. Asked by a reverse
  proxy (auth), the hop before it counts. The PROXY protocol is taken only
  from addresses listed, not from a named proxy's ranges. Rules and
  routes see the proxy as `req.proxy` (`cloudflare`, `trusted` or `""`),
  a decision's details say what it came through, and the search, log
  shipping and Graylog have it as `proxy`. A new page, *Behind a CDN*.

### Changed

- The overview's panels can be half or full width and hidden, by the ⋯ at
  the end of each heading: on a wide screen two half wide panels stand side
  by side. Hidden panels are listed under the panels, each to show again,
  and the browser keeps it all with the order.
- The ? of one JA4 or one cipher suite says only what that one says, with
  the way to its decisions and a link to the docs. What a JA4 or a cipher
  suite is, the ? of the list says, and *The TLS hello* in the docs at
  length, with a new part on cipher suites.

### Fixed

- A part folded away in the dashboard (the cipher suites of a decision,
  say) closed again at the next live refresh. It stays as you left it.
- What tempeh learned of the traffic was kept as it began to stop, before
  the requests still running had finished, so those could be missing from
  it. It is kept once the server has stopped.

## [0.21.3] - 2026-11-26

### Fixed

- What tempeh learned of the traffic is kept once more as it stops, but
  tempeh could exit before that was written: an update lost up to an hour
  of learning. It waits for it now, at most 15 seconds.

## [0.21.2] - 2026-11-26

### Fixed

- After an update, a browser behind a CDN could run the old dashboard
  scripts with the new page for hours: Cloudflare's *Browser Cache TTL*
  turns `no-cache` into `max-age=14400`, and the new TLS panel stayed
  empty. The pages now ask for every script and style with a version taken
  from all of them, modules import each other with it, and a new tempeh is
  a new address for each.
- On a phone, the world map's readout of a country lay over the menu once
  it was opened. It stays in the map now.

## [0.21.1] - 2026-11-24

### Fixed

- The docs did not say that `tls.extensions` leaves out the server name
  and ALPN, as the JA4 does: a rule written as `!("0000" in
  tls.extensions)` would have matched every TLS client. The docs say so
  now, and the dashboard counts the extensions "besides SNI and ALPN".
- A click in the TLS panel or on a JA4 searched with the value as it came
  from the client, unquoted: an ALPN such as `x OR *` searched everything.
  Such values are quoted now.
- A JA4 from a proxy with HTTP/3 or an unknown first protocol counted as
  *none offered*; it counts as `h3` or *other* now.
- The cipher suite explanation called the anonymous Diffie-Hellman suites
  fixed-key; they agree a new key each time, and their weakness is that
  nothing proves the server.
- A raw JA4 read back from a log system is checked in its first part too.

## [0.21.0] - 2026-11-24

### Added

- The TLS hello, whole: where tempeh ends TLS it keeps the JA4 unhashed
  (`ja4_r`), the cipher suites, extensions and signature algorithms it
  offered. Rules read them as `tls.ciphers`, `tls.extensions` and
  `tls.sig_algs`, and the JA4 in its parts as `tls.ja4_a`, `tls.ja4_b` (the
  cipher suites' hash) and `tls.ja4_c`. The search finds `cipher:`,
  `ja4_r:`, `tls_version:` and `alpn:`; log shipping sends `ja4_r` and
  `alpn`; `tempeh ctl why` lists the cipher suites.
- A decision's trace and a request opened in the rule tester show the
  hello: version, ALPN, server name, GREASE, the JA4 in its parts (each a
  search for the decisions that share it), and the cipher suites by name,
  the weak ones marked. A cipher suite's ? says how its key is agreed, how
  the server proves itself, what encrypts, whether it keeps forward secrecy
  and why a weak one is weak. The quick rule from a decision can pick the
  cipher suites' hash, TLS 1.2 or older, no server name, no ALPN, or weak
  cipher suites offered.
- The overview's *TLS* panel: the TLS versions and first protocols, the
  cipher suites offered and the hashes of the cipher suites and
  extensions, each a search for its decisions. `GET /v1/stats` has them as
  `tls_versions`, `alpn`, `ciphers`, `ja4_b` and `ja4_c`, and `GET
  /v1/tls/names` names what a hello offers.

- Each JA4 in the top list and in an anomaly's evidence has a ? of its
  own, which takes that one apart and says what its parts suggest: a
  hello to an address without a name, or without a protocol for after it,
  is more often a script's. The ? beside the list's title still says what
  a JA4 is.

### Fixed

- The top lists overlapped at some window widths: a long name pushed its
  count into the next list. A name now ends in "…" where its list ends.

## [0.20.0] - 2026-11-24

### Added

- An anomaly's card shows how far its traffic is from normal as one big
  figure (*16×*, *−91%*). Beside it is the last hour as a line over the
  normal, where the anomaly began marked, and pointing at it says the
  minute. Under a rise, a bar says how much of its requests tempeh stops
  now.
- A rule added from an anomaly carries the tag `anomaly:<id>`, and the card
  names it with its mode and hits, *show the rule* and *enforce*. Such
  cards move under *With a rule made from them*. The anomaly stays until
  the traffic is normal again.
- A suggested rule that was added already says how it stands (in shadow or
  enforced, its hits) instead of offering to add it again, and comes last.
  `GET /v1/patterns` and `GET /v1/anomalies/{id}` give `rule` on it.
- *The last week* on the anomalies page draws each anomaly of the last
  seven days on a row for its host and route, so one that comes back each
  night shows as a pattern.
- `policies/agentic-attacks.yaml`: rules against AI agent attack
  frameworks (ARTEX, HexStrike, CyberStrikeAI), from ThreatDefence's
  agentic attack detections (MIT). Their User-Agents, the markers their
  probes leave in URLs and headers, and unsigned JWTs (`alg: none`) are
  blocked. The attack tools seen with them get a challenge. The AI agents
  people work with are left out.
- The address list of those intrusions as a preset,
  `threatdefence/agentic-attacks`, with a rule that challenges its
  addresses, in shadow.

### Fixed

- Test a rule: an opened request said *from [object HTMLSpanElement]*
  where its country belonged. It now says the country with its flag and
  the network on lines of their own, as a decision's trace does. The
  matches show the client's flag. The worker column is only there for
  more than one worker, and in a narrow box the status gives way.
- A lookup's count of the day went past `daily_limit` (105 of 100): each
  worker counted a lookup it then refused, once after every start. It
  counts only the lookups asked now. A worker that just started showed 0
  instead of the cluster's count.
- The status page said *limit reached* and *0 of 100* when the service's
  allowance was used up (a 429 from GreyNoise, say). It now says *used up
  at* the service and until when.

## [0.19.0] - 2026-11-24

### Added

- Anomalies: tempeh learns what each host's traffic looks like at each
  hour of the day, from its good requests only, and says when it leaves
  that for minutes on end: a flood, a wave of errors or blocks, many
  clients, visitors from countries, networks, JA4 fingerprints or
  User-Agents its good traffic never brought, or a site whose visitors fell
  away. It speaks once it knows a week of the hour. Under *monitor →
  anomalies*, a card for each host and route with the evidence from the
  decisions of its time; `GET /v1/anomalies`; and the `anomaly` alert, on
  by default, one message a host. What it learned is kept in
  `learned-traffic.json.gz` next to the stats and in Redis.
- Rules from an attack: what the suspicious requests had in common and
  good requests did not, written as rules that would stop them and hit no
  good request in memory, under *Patterns of the last hour* and in an
  anomaly's details (on its host). Each says what it matches and what
  tempeh stopped already; *test it* loads it into the rule tester, *add in
  shadow* adds it. `GET /v1/patterns`. tempeh never adds one by itself.
- `anomalies.signal` (off by default) lets rules read what was learned:
  `anomaly.host` and `anomaly.route` (an anomaly is open there),
  `anomaly.metrics`, and `anomaly.new`, what the request brings that the
  host's good traffic never brought, once a week is learned. The trace on
  the dashboard and in `tempeh ctl why` says what it told the rules.
  Rules read rises only, no `blocked`, and errors only of what the site
  answered, so a rule that challenges during an anomaly cannot keep it
  open; the request path reads it without a lock.
- The alert kinds' explanations on the dashboard are in German too.
- A ? beside a JA4 explains it: the code taken apart (transport, TLS
  version, server name, ciphers, extensions, first protocol), what it can
  and cannot tell, and in a decision's trace whether it fits the browser
  the User-Agent names. In the trace, under *Bans* and at the top list.
- A ban of an address or a network keeps the country it came from: a
  repeat offender's from its request, one made on the dashboard or through
  the API from the GeoIP database or the address's latest decision. The
  dashboard shows its flag under *Bans*, and `tempeh ctl bans` a column.

### Fixed

- In German or English, the rule tester's list of matches and the decision
  list's *This filter* stopped drawing after actions and modes were shown in
  the page's language: a list of their own hid the function that names them.

## [0.18.0] - 2026-11-24

### Added

- The dashboard speaks German too, and so do its sign-in and the MCP
  consent page. A browser that prefers German over English gets it; the
  flags at the sidebar's foot change it (kept in the `tempeh-lang`
  cookie). Actions, modes and client categories show in it too; rule
  titles, fields, the search syntax and the docs stay English.

### Fixed

- The *Logins* panel's line under an endpoint reads as its setup (*Set up
  as:*), and says *No logins here* when the window had none: on a quiet
  endpoint it was taken for logins that the figures did not show.

## [0.17.0] - 2026-11-22

### Added

- Rule hits count every worker's matches since the rule was added, and a
  restart or a rollout keeps them: in Redis with a cluster (`rule_hits`),
  else in `rule-hits.json` next to the bans. They used to start over with
  each worker. A deleted rule starts over; `tempeh_rule_hits_total` stays
  per worker.
- The rule tester says why a request matched: each match shows what the
  rule read of it (`client.asn 396982`, `cs-uri-query /shell.php?cmd=id`),
  and opens in place to the request: its line, its headers (one the rule
  read marked), its body's shape and what tempeh knew of the client. A
  pasted request shows what the rule read too.
- A CEL rule that compares a value with a constant of another kind
  (`mcp.endpoint != ""`, where `mcp.endpoint` is a bool and so always
  differs) is flagged in the rule tester, and in the log and on *status*
  when it loads.
- The dashboard takes the whole width on wide screens, 2K, 4K and
  ultrawide included, instead of stopping at 1440 or 2200 pixels. From
  2400 the rules stand beside their tester, which stays in view as the
  list scrolls; the decisions give their trace more room, and the world
  map takes two thirds beside its countries.
- The *Logins* panel says how each endpoint is set up (method, identity
  provider, account field, what tells a failed login, the places taken at
  the upstream), and its figures are filters: the endpoint's logins, its
  failed ones, a most-failed account's failures. The decisions search
  takes `login`, `login_failed` and `login_account`; log shipping sends
  `login` and `login_failed`.
- The world map can be maximized: the four corners under its zoom show it
  alone, over everything, as large as the window lets it be; escape brings
  it back. Its grid follows the size it is drawn at, so a large map is fine
  at once and zooming grows its dots (by zoom alone, each step met a grid
  twice as fine and the dots never changed). Going back to the whole world
  has a globe now, not the corners.
- Dragging an overview panel shows the page as it will be: the panel's
  heading rides the pointer as a card, the others glide aside as it passes
  them, and it settles into its place on release. The arrow keys glide it
  too; nothing glides with reduced motion.

### Changed

- The documentation is a page per topic in `docs/`, written to read on
  GitHub as it is, instead of one README of 8400 lines. The README is the
  repository's front page: what tempeh is, where to start, and every page
  by part. The site and the dashboard's `docs/` are built from the same
  pages, at the same addresses.
- **GreyNoise is one of the lookups.** Its own section, API and dashboard
  card are gone: `lookups.greynoise` turns it on (`enabled`,
  `daily_limit`, `min_score`, `cache`), rules read
  `client.lookups.greynoise.classification`, `noise`, `riot`, `name` and
  the new `last_seen`, with `known` and `found` (for the old `seen`), and
  decisions ship and are searched as `lookup_greynoise` and
  `lookup_greynoise_<field>`. It shows under *lookups* on the dashboard,
  its key under *service keys* as before. tempeh refuses to start with a
  `greynoise:` section and says where it went; `client.greynoise` and the
  `greynoise*` log fields are gone, `/api/greynoise` too (`GET /api/lookups`,
  `PUT /api/lookups/greynoise`). The shipped `greynoise-malicious` rule reads
  the new name. An answer the old lookups kept in Redis is asked again.
- tempeh's own service definitions may link an address to the service's
  web app on another host (GreyNoise's `viz.greynoise.io`); a definition
  of your own, or one replacing a built-in by its id, still links within
  the lookup's host or the site's.
- *configure* → *integrations* shows one service at a time: a list on the
  left names each with its state (*on*, *off*, *needs a key*), the one
  picked opens beside it (`&int=` in the address), its form on the left and
  what it did on the right. The page no longer stacks every service down
  one narrow column.
- AbuseIPDB's lookup and the reports to it share one page under
  *integrations*, one under the other; an old `&int=reports` link opens it.
- The documentation takes the whole width, prose included, as tables and
  code did, and so do the dashboard's texts (the settings, the audit log's
  lede, the search's note): a narrow measure beside full-width tables read
  as cut off on a desktop.

### Fixed

- A rollout with Redis kept the overview's, the bots' and the other
  stats of the last day only as far as the shared stream reached (the
  last `cluster.redis.events` decisions, 100 000), often a few hours. Each
  closed minute is now kept in Redis for the retention period
  (`stats-minute:<minute>`, compressed, expiring), and a new worker puts
  them back before it replays the stream; what the stream replays of a
  minute put back counts for the day only.
- The sign-in pages no longer show bare for a moment in Firefox, a blue
  link on white while the styles load. The dashboard served its styles,
  scripts and fonts with `no-store`, so each step of a sign-in fetched them
  afresh, in two rounds (`app.css` imported the other two). They now carry
  an ETag and come back as a 304 while unchanged, and the three style
  sheets are linked side by side. The page and the API stay `no-store`.
- The decisions search's field list hits the field under the pointer: the
  links' hit areas lay over the next line's fields there, so a hover
  named another field and some could not be clicked. The short names
  (`id:`, `ip:`, ...) can be clicked too. The drain and maintenance links
  on a phone's status page no longer overlap either.

## [0.16.0] - 2026-11-20

### Added

- New decisions show on the dashboard within a second instead of with the
  next 15 s refresh: the live stream says when the event log moved
  (`decisions`), and the page then fetches only the list and the figures
  (totals, charts, tops, the map). The rest of the page keeps its 15 s
  refresh.
- IPv4 clients in a hosting network are counted in their /24
  (`swarms.network_prefix_v4`, 0 for none), as IPv6 clients are in their
  /48: a scraper that takes the next address of a cloud meets what the
  others earned (`client.net_*`, `network-rotation`,
  `network-reputation`, both still in shadow mode). An internet provider's
  ranges are not counted: they are households, often behind
  carrier-grade NAT. Verified bots are counted in no network, IPv6 ones
  included, so Googlebot lends Google's ranges neither clients nor a
  penalty. The rules, the trace and the dashboard say "clients" of a
  network now, not "/64s".
- A host's routes, by path, method or a condition, and the backends, are
  edited on the dashboard (*configure* → *upstreams*): a card per route in
  the order they are tried, checked before a save (the lines of
  tempeh.yaml that change, the YAML, warnings about routes never reached
  or requests no route takes), and saved on what the editor read, so a
  change someone made meanwhile is not overwritten. Addresses the
  dashboard gives are `guarded`, URL passwords stay hidden and kept, and a
  change to the site the dashboard is opened under needs its name typed
  and is undone within a minute unless the page confirms it through the
  new route. Where tempeh.yaml is not written, the editor gives the YAML
  to paste. The other workers get the change in the same YAML.
- The route editor tries a pasted request on the routes in effect and on
  the draft, and a check tries the draft on the site's recent requests in
  memory (how many would go elsewhere, to 404, or be refused). Earlier
  versions of a site's routes or a backend come from the config history
  (now the newest 50) and can be taken as the draft. After a save the
  page says on how many workers the change is in force (heartbeats with
  `cluster.redis`). All of it is under `/v1/` too, and `tempeh ctl routes
  show|versions|plan|set|restore` and `tempeh ctl backends` do it over the
  admin port.
- Services as definition files (`integrations`): who a service is, the
  key it takes and the hosts that key may go to, and the address lists it
  offers. tempeh ships Tor, Spamhaus, abuse.ch (ThreatFox, URLhaus, Feodo
  Tracker), IPsum, FireHOL (levels 2 and 3), CINS Army, blocklist.de,
  Emerging Threats, GreyNoise and CrowdSec; `integrations.dir` adds more
  or replaces one, so a new list or service needs no new tempeh.
  `feeds.lists` takes `preset: <service>/<list>`, and the definition
  brings the address, key and format at every load. Keys are set under
  *service keys* on the dashboard (kept as secrets) or with
  `TEMPEH_<SERVICE>_KEY`, and go to their service's hosts only, in a
  header or the URL's path (`{key}`, never the host), redirects included;
  a host that is not plain ASCII is never one of them. A file of one's
  own names no secret or variable for its key (tempeh names them after
  the id), so it can claim no other credential, and one that replaces a
  built-in service sends the key to that service's hosts or fewer. No
  error, log line or status shows a key, and a link of one's own stays
  on its hosts, redirects included, without a `Referer`.
- Lookups at other services besides GreyNoise (`lookups`): AbuseIPDB,
  ipapi.is and Shodan InternetDB ship, each off until enabled, and a
  definition's `lookup:` block adds one of your own. As GreyNoise's, they
  ask only about suspicious clients, in the background, within a daily
  limit and the allowance the service's answers tell, and spare clients
  the answer would not change. Rules read
  `client.lookups.<service>.<field>` (with `known` and `found`); the
  shipped `abuseipdb-reported` and `internetdb-compromised` rules only
  score, in shadow. An answer is read into the definition's fields and
  types only, strings and lists cut to their limits; it goes out over
  public addresses only, without a proxy; ipapi.is gets its key in the
  POST body. *configure* → *integrations* → *Lookups* turns each on, sets
  its limits and checks an address now.
  A decision on a client a service asked about ships `lookup_<service>`
  (`found` or `not_found`) and, when found, `lookup_<service>_<field>`; the
  decisions search takes them, in memory and over older decisions in the
  log system, which matches the marker, bools, whole numbers and fixed
  words itself. What comes back from a log record is held to the
  definitions.
  The decision's page and `tempeh ctl why` show each answer, GreyNoise's
  too, and *system* → *status* lists the lookups turned on. A service with
  a lookup has an id of letters and digits, and fields that ship at most
  4 KiB per decision.
- Reports to AbuseIPDB (`reports.abuseipdb`), off and a dry run until
  turned on: only enforced blocks by rules that say what the attack was
  (`report:` in a policy rule, or `rules` by id, pattern or Sigma tag),
  never a trusted proxy, an address never escalated, a confirmed bot, a
  request a browser sent (Sec-Fetch-Site), a rule that only failed to
  evaluate, or a rule on others' word (lists, GreyNoise, lookups).
  AbuseIPDB is asked about the address first, and a CDN's, a mobile
  network's, a crawler's or one it knows as benign is left out. One report
  per address a day and 50 a day by default, shared through Redis; a
  report carries the rule's title and the time, nothing of the request.
  `sensitive-files` and the PHP2Shell rules name their categories.
  *configure* → *integrations* shows the rules it reports and the latest
  outcomes.
- The dashboard serves this documentation itself under `docs/`, to those
  signed in: the image brings the site along (`dashboard.docs_dir`,
  `/usr/share/tempeh/docs`; `--build-arg DOCS=off` leaves it out), and the
  docs link goes there while `docs_url` is left at its default. No docs
  container is needed for it; `./setup.sh` adds one only for a site of its
  own.
- Address lists in CSV (a column by its header, also one in a `#`
  comment, or its number) and JSON (a field of an array of objects, read
  as a stream), with `where` for the rows to keep. Values may carry a port
  or be a URL whose host is an address. A small list (under 100 entries)
  may shrink, and comments only, a header without rows or an empty array
  make an empty list, as Feodo Tracker's is at times. The last good copy
  on disk belongs to its source: a list added again under the same name
  from elsewhere starts afresh.

### Changed

- A route of its own with a `name` unique in its host's list gets a sticky
  cookie named after the name, not its place, so adding or moving routes
  keeps its visitors where they are; such routes with `sticky: cookie`
  start over once. A sent `host` must be a name (no path or spaces), a
  route naming a backend may not set health keys or `guarded` (the
  backend's), and a sticky cookie may not take the name of tempeh's own.
- GreyNoise's lookups run on an engine of their own (`internal/lookup`),
  which other services' lookups will share. Nothing changes for GreyNoise:
  the same queue, pace, limits and cache, and the same names in Redis, so
  workers of two versions keep sharing answers.
- GreyNoise looks up no client of a host under a bypass, no trusted
  proxy's own address, and no client challenged only because the host is
  under attack; it counts as *spared* only a client it would have looked
  up. A daily limit raised on the dashboard lets lookups go on the same
  day, and an address with an IPv6 zone is never looked up.

### Fixed

- The documentation did not build from a checkout with CRLF line ends
  (git's `core.autocrlf` on Windows): the table of contents became a page
  that the nav lacked.
- The README gave the image as ~29 MB, long out of date: it is about
  15 MB to pull, 60 MB unpacked with the documentation.
- A reload no longer resets every upstream: one whose settings did not
  change keeps which addresses are out or warming up, its requests in
  flight and its connections, so a dead address does not get requests
  again after a rule or route edit. One dropped closes its idle
  connections.
- GreyNoise's free allowance (50 lookups a week with a key) no longer runs
  out in an hour. tempeh reads what the key has left from GreyNoise's
  `X-RateLimit-*` headers and spreads it over the time until it renews,
  shared between workers; with none left, or after a 429, it stops until
  then rather than until midnight. Clients whose answer would change
  nothing (banned, blocked outright, on a GreyNoise list, confirmed bots)
  are not looked up, and the queue takes the most suspicious first. The
  dashboard shows what is left, until when, and how many were spared.

### Security

- A page elsewhere that made its visitors' browsers fire requests in the
  background could still get them refused and banned: the requests ran up
  the client's counts (`client.rate_1m` past `flood`), and the visitor's
  own page views were then blocked by a rule, with full penalty. Requests
  another site's page made now count apart: the client's own requests are
  judged without them, a cross-site one with everything, and a
  Retry-After given to a cross-site request makes only cross-site
  requests early. With `cluster.redis`, update all workers together: one
  from before this release ignores everything an updated worker shares of
  its clients (counts and reputation), until it is updated too.
- `sensitive-files` missed a backup or dump with path parameters after its
  name (`/db.sql;x`), which Tomcat, Jetty and Spring drop before they
  serve `/db.sql`.
- With `privacy.addresses: pseudonymize`, a Sigma correlation grouped by a
  field mapped to a header that carries an address (`x-real-ip` through
  `sigma.field_map`) kept the address in the counts shared through
  Redis. Every group-by value now has its addresses replaced by their
  pseudonyms, as `c-ip` already had.
- On a host with several routes, `spec: auto` could take an API's
  document from another route's backend (the one at the root), and every
  request of the API was then judged by another API's endpoints;
  robots.txt was read along the route a visitor's GET takes, not the
  crawler's, so a route for some user agents had its crawlers judged by a
  robots.txt they are never served. `auto` now takes a document only from
  the route that serves the API's path, robots.txt comes from the route
  the crawler's own GET of it takes, and the log, `tempeh check` and the
  answer to a reload name APIs whose requests can go to several routes.
- A page anywhere could get its visitors banned: a dozen `<img>` tags
  pointing at blocked URLs (`/.env`) gave each visitor's address, and
  everyone behind it, a repeat-offender ban, and four were enough for the
  visitor's own page views to keep its reputation up until the ban came.
  A browser's request another site's page made (`Sec-Fetch-Site:
  cross-site` or `same-site`, from a client that looks like a browser) is
  still refused, but builds reputation only to below the block threshold,
  with no ban, kernel drop or network and swarm penalty. A block that only
  the client's reputation decided earns no more penalty. A share link
  another site makes a browser fetch counts against no one either.
- About 45 KB of padding in the path, or 51 KB in an unrelated cookie,
  took a request past a rule's CEL cost limit, and under the default
  `fail_open: true` the rule was skipped: `sensitive-files` and the
  PHP2Shell patch let such attacks through. A request past a rule's cost
  limit now counts as matched by it whatever `fail_open` says, if the
  rule blocks, tarpits, challenges or sends to the labyrinth (in shadow
  mode, towards what enforcing would do); the rule tester counts it the
  same way. A route's `when` past its cost limit refuses the request
  instead of letting it fall to the route after it. When the rules load,
  the log, `tempeh check` and the answer to a reload name your own rules
  that would refuse an ordinary large request that way (8 KB in path,
  query and cookie).
- With `privacy.addresses: pseudonymize` and `cluster.redis`, the MCP rate
  of a client without a session was shared under the client's address
  (in Redis, its replicas and backups): now under its pseudonym, the same
  on every worker.
- After Redis lost its data, the first escalation or unblock any worker
  made gave the shared blocklist a version again, nobody saw the loss, and
  every worker dropped every other escalation, so the enforcers lifted
  them in the kernel. Every worker now sees the loss for itself, whoever
  writes first: a store that starts again has a version far from the one
  the worker read. It then gives the store all it holds in the same write
  and drops nothing in that round. Expired entries are removed from Redis
  only while they are still the ones read, not after another worker
  escalated the address again, in one change per batch of 500. A worker just
  started answers `GET /v1/blocklist` with 503 until it has read the
  shared list, for up to 30 seconds, so an enforcer keeps the list it had
  instead of lifting the others' escalations. Entries from other workers
  are left out when they overlap this worker's `kernel.never_escalate` or
  expire later than 24 hours (or twice `escalate_ttl`).
- The same for bans, rule modes, bypasses, the record tables (tokens,
  shares, hosts, routes, offenders and the others) and the uploaded rules:
  after Redis lost its data, only the worker that wrote first saw it, and
  the others replaced their tables with what that worker had, dropping
  bans, tokens or routes it lacked. Every worker now sees the loss and
  gives the store what it lacks of its own, not its older values of what
  is there. A removal made in the minute after a worker saw a loss (a
  revoked token, a lifted ban, an ended bypass) holds: when a worker that
  sees the loss later gives the entry back, the worker that removed it
  takes it out again, as long as it still holds the value removed.
- An IPv6 client outside a `kernel.never_escalate` range could still be
  escalated, or banned as a repeat offender, with its whole /64 when that
  /64 holds the range, taking the protected hosts along. Neither happens
  now.
- A client could mark healthy upstream addresses down by sending a body
  slowly: the wait for the response headers (`timeout.response`) ran
  while the body was still arriving, and its end counted against the
  address. It now pauses while tempeh waits for the visitor's next bytes,
  so a slow upload within `read` also gets its answer instead of a 504; an
  upstream that stops taking the body, or does not answer once it has it,
  is still given `response`. An upstream that closes a slow upload itself
  (nginx's `client_body_timeout`) is not counted against either.
  `limits.read_timeout: 0` now sets no bound at all, as it says. HTTP/3
  had no read deadline at all:
  `limits.read_timeout` and a route's `read` now hold there too.
- The audit log's `config_diff` of a dashboard change in tempeh.yaml no
  longer carries the user, password or query of a URL in it (an upstream,
  a list, an Apprise URL); they stay in the file only.
- A route the dashboard wrote into tempeh.yaml lost the checks of every
  connection it had in the data directory: now it carries `guarded: true`
  there, and the edge checks it again (no loopback, link-local or
  metadata address, not tempeh's own ports, after DNS, health checks
  too). Routes written into the file before this need `guarded: true`
  added by hand. `upstream_allow` (by hand only) lets guarded routes
  reach an address anyway, such as an app beside tempeh; tempeh's own
  ports only through an entry with that address and port.

## [0.15.0] - 2026-11-18

### Added

- The dashboard's tables sort by a click on a column's head (up, down, and
  back to their own order), and every one of them pages the same way: where
  the page stands, *newer* and *older*, and 10, 25, 50 or 100 rows a page,
  kept per table in the browser. The decisions and the audit log, paged by
  the server newest first, get the page size. *Hosts* pages like the rest
  instead of *show all*.
- Rules you added or uploaded are edited in place: *edit* in *Rules* (now
  for uploaded Sigma rules too) opens one in *Test a rule*, and *save* puts
  it back with its mode, so a rule in enforce stays in enforce; *save in
  shadow* sets it to shadow. A new id makes a new rule. Behind it,
  `POST /v1/policies` and `POST /v1/sigma` take `?mode=keep`, as does
  `tempeh ctl sigma add -mode keep`.
- `req.bad_base64` names where a request carries Base64 with padding no
  encoder writes (more than two `=`, or a length short of a multiple of
  four, from 16 characters): a path segment, query value, cookie or
  header. The default rule `base64-bad-padding` blocks it: Java's AVX-512
  Base64 decoder writes out of bounds on such input (CVE-2026-114938,
  Java4Shell). Body values are not checked.
- The default rule `brotli-request-body` blocks request bodies compressed
  with Brotli, of any type. Browsers send none, and a crafted one overflows
  the Brotli decoder of the app behind tempeh (CVE-2026-111497,
  Broccoli2Shell: libbrotli 1.0.3 to 1.2.0 in Node.js, Bun, Envoy and
  Python). Forms, JSON and XML in Brotli were refused already.
- Two default rules against PHP2Shell (CVE-2026-109618, CVE-2026-109619)
  next to `limits.body.deny_fields`: `php-session-id-in-upload` blocks
  `PHPSESSID` sent as a part of an upload, and `php-session-id-malformed`
  a `PHPSESSID` cookie or query value PHP never issues (anything but
  letters, digits, `,` and `-`, or more than 256 characters).
- tempeh has an MCP server of its own (`dashboard.mcp`): Claude (web,
  desktop, phone, Claude Code) and other MCP clients read traffic,
  decisions, traces, bans and status, and, for operators who tick it, ban,
  unban, forgive and challenge everyone, never turning protection off.
  tempeh is the OAuth 2.1 authorization server for it (RFC 8414, 9728,
  8707, 9207, 7009, PKCE with S256 only, Client ID Metadata Documents;
  registration only with `registration: true`), and people allow a client
  on the dashboard, signed in as they are there; their role is read again
  on every call. Access tokens are opaque, hashed, bound to the MCP URL and
  last an hour; refresh tokens rotate, and one used again ends its grant.
  The listener serves only the MCP and OAuth endpoints, so the dashboard
  can stay private. Grants are listed and taken back under *configure /
  access* and through `/v1/mcp/grants`, actions are audited as
  `actor_type: mcp` and alerted as `mcp`. MCP 2026-07-28 and the earlier
  versions are spoken on the same endpoint. A client's metadata may list
  grant types tempeh does not hand out (claude.ai's names the JWT bearer
  grant); it needs `authorization_code` among them. A client refused after
  the sign-in gets a page that leads back to the dashboard, not into
  another sign-in.
- The dashboard is live: a change made anywhere (another dashboard, `tempeh
  ctl`, another worker, tempeh.yaml, tempeh itself) shows on every open
  dashboard at once, without a reload. `GET /api/stream` sends
  Server-Sent Events that say what changed, never what it is; the page
  fetches it as before. Bounded, kept open through proxies, ended with the
  sign-in.
- Address lists whose link signs itself in (a token in its path or query,
  as GreyNoise's token links have, or a user and password): added on the
  dashboard, the link is kept as a secret, and tempeh.yaml (`url_secret:
  true`), the audit log and the dashboard see it without the token. The
  *GreyNoise Block* preset takes either of GreyNoise's links; a token link
  needs no API key.
- The overview's world map takes half the width, its busiest countries
  beside it; pointing at one inks it on the map. The countries left the top
  lists.
- GreyNoise in log shipping and the decisions search: a decision on a
  client GreyNoise was asked about ships `greynoise` (its classification,
  or `not_seen`), `greynoise_noise`, `greynoise_riot` and `greynoise_name`,
  and the search takes the same fields, also over older decisions in a log
  system. Without GreyNoise none of them are shipped, and the dashboard
  neither lists nor suggests them.
- The world map's readout shows the country's flag.
- The dashboard's overview panels move: drag one by its grip, or lift it
  with space and move it with the arrow keys; each browser keeps its order,
  and a button puts the first order back.
- A world map on the dashboard's overview: each country's dots in a shade
  of the gold by its requests in the window (with GeoIP), on a log scale; a
  hover names the country with its count and share, a click shows its
  decisions (a tap, then another, on a phone), it zooms up to 8 times with
  finer grids (buttons, the wheel, two fingers) and a drag moves
  it, a country that sent more
  since the last update pulses once, and every country is in a table under
  it. `/v1/stats` and `api/stats` have `countries`: every country seen,
  counted exactly per minute and per day, not only the top N.
- The dashboard's sign-in (`auth: oidc`) asks for an email address or user
  name first and goes on to the provider only with one, handing it on as
  `login_hint` (`dashboard.oidc.ask_name`, on by default; `false` goes to the
  provider at once, as before). Every name goes on alike: nothing says
  whether `roles` names it. Behind the panel the sign-in pages draw the
  world in dots with requests flying in, an illustration made in the
  browser and captioned so, still with reduced motion.
- GreyNoise (`greynoise`): tempeh asks GreyNoise's community API about the
  clients it blocked, challenged or tarpitted, or scored `min_score`, in the
  background and never on a request's path, at most once a second within
  `daily_limit`, and keeps the answer for `cache`; with `cluster.redis` the
  answers and the day's count are shared. Rules see `client.greynoise`
  (`known`, `seen`, `classification`, `noise`, `riot`, `name`), and
  `policies/default.yaml` ships `greynoise-malicious`, which scores 30, in
  shadow. Public addresses only; off with `privacy.addresses: pseudonymize`.
  On the dashboard, *Settings* → *integrations* → *GreyNoise* (admins) sets it,
  with the key kept as a secret (or `TEMPEH_GREYNOISE_KEY`) and *check an
  address now*; a decision's trace shows the answer with a link to the
  address on GreyNoise, and *Status* the day's lookups. `GET`/`PUT
  /api/greynoise`, `POST /api/greynoise/check`.
- GreyNoise Block lists as address lists: `key: greynoise` on a list fetches
  it with GreyNoise's key in a header, so neither its URL nor tempeh.yaml
  holds the key; it goes to `greynoise.io` only (another host, a redirect
  away and a URL with `key=` are refused), and a new key fetches the list
  again at once. The dashboard's address lists have a *GreyNoise Block*
  preset, and `policies/default.yaml` ships `greynoise-block-list` (block,
  in shadow).
- Links to what was set on the dashboard: an address list's source and the
  Apprise server open in a new tab, with the arrow that says so.
- A *docs* link at the foot of the dashboard's sidebar, to `dashboard.docs_url`
  (`TEMPEH_DASHBOARD_DOCS_URL`): tempeh's README by default, the
  documentation you host once `setup.sh` sets it up.
- Dashboard pages: overview, decisions, bots, rules, bans, apis, the parts of
  the settings and audit, in a sidebar; the bar over the page keeps the two
  icons; the time window and the host picker sit over the overview, the
  decisions and the bots, the version and the status under *system*.

### Changed

- The dashboard's sidebar has an icon for each page and folds to a rail of
  the icons alone (« and »), kept so in the browser, a tooltip naming each
  page. Its name stands alone beside the logo with the line under it. On a phone the menu button moved to the bar's right end and
  turns into ✕ while the pages are open.
- *Hosts* finds names as they are typed in its field, a `*.domain` by a
  name it serves too; admins still add what is typed with *serve*.
- The note on where the dashboard's changes go stands once, at the foot of
  *status*, across its width, not under every part of the settings.
- The dashboard's tables keep words whole (a short column no longer breaks
  "microsoft" into a letter a line), set their columns further apart on a
  desktop, and end rows with their actions flush right.
- The documentation reads easier: the prose in the reader's own system face at
  16 px on a line of about 80 characters, Martian Mono kept for headings
  and code, notes and screenshots in the site's colours and width. Long
  lists and paragraphs became short sections, tables and notes, with
  rarely needed detail folded away; the highlights come in four short
  tables, each row linking to its page. The dashboard has three pages
  (the dashboard, changing things, signing in and roles), logins one of
  their own, and the screenshots show the dashboard as it is now.
- The dashboard has a sidebar with its pages in four groups (monitor,
  protect, configure, system) where it had tabs across the top, and a bar
  over the page that says where you are beside the live status; on a phone
  the sidebar is a bar with a menu. The decisions are a page of their own
  (`?page=decisions`; a link with filters from before opens it), the swarms
  moved to *bots*, and the parts of the settings are the sidebar's items.
  Lists and two-column parts take their columns from the width beside the
  sidebar.
- The dashboard header's wordmark keeps its colour on hover.
- The dashboard's settings are in parts, each its own item in the sidebar
  (*configure*: *hosts* (served and refused), *upstreams*, *access* (shared
  links and API tokens), *integrations*, *pages*; *system*: *status*). The
  part is in the address (`?page=settings&sec=...`), and each
  part fetches only what it lists, where the page loaded everything before.
  In the pages editor the page tabs lead both columns: the fields are the
  texts of the page in the preview, then what every page shares, and the
  preview stays beside them while you scroll.
- The documentation image and the nginx setup.sh writes run nginx 1.31.9
  on alpine-slim (from 1.30.6). It fixes nginx's HTTP/2 use-after-free
  and window underflow (CVE-2026-123633, CVE-2026-123007), out today,
  taken at once as they are critical. The slim image keeps what the
  configs use: the HTTP core, HTTP/2, TLS, realip and stream are built in,
  and both configs pass `nginx -t` in it.

### Fixed

- The decisions' *labyrinth* filter shows once a rule that sends there is
  loaded (enforce or shadow) or a page of it went out, on the decisions
  page too; it showed only while the overview's window counted a page.
  The status has `labyrinth` and a `labyrinth` counter for it.
- Rule hits no longer go back to 0 on every reload (a rule edited or
  switched, Sigma fetched, tempeh.yaml changed, another worker's change):
  a rule keeps its count by its id, on *Rules* and in
  `tempeh_rule_hits_total`. Counts are a worker's, since it started; the
  page says so.
- The dashboard's bar no longer says *live* after *pause* closed the
  stream.
- The alerts' state no longer repeats the Apprise server beside it; the form
  shows it.
- A button that asks *sure?* first (remove, unban, withdraw and the
  others) could act on the first click after the dashboard refreshed its
  list, without asking: its state now holds across a refresh.
- The dashboard showed a GreyNoise token link whole, token and all; it shows
  links without their token now.
- Counts in the overview's top lists broke across lines on wide screens;
  a count keeps its digits together.
- No blue tap flash or autofill colour on the dashboard's buttons and
  fields (the sign-in's *Continue* among them).
- GreyNoise's HTTP 429 with a key set no longer suggests getting a key; it
  says the key's own limit is reached until tomorrow.

## [0.14.0] - 2026-11-16

### Added

- Alerts are set on the dashboard (*Settings* → *integrations* → *Alerts*,
  admins): the Apprise server, the destinations or a saved configuration's
  key and tag, which events, how long to gather them and the attack
  threshold, with *send a test* and what was sent, failed and why. The
  server, destinations and key can hold credentials, so what the dashboard
  sets of them is kept as a secret in `secrets.json` in the data directory
  (0600) and, with `cluster.redis`, in a `secrets` table: never in
  tempeh.yaml, never shown again, never in the audit log. The rest goes
  into tempeh.yaml. An environment variable (`TEMPEH_APPRISE_URL`,
  `TEMPEH_APPRISE_URLS`) wins over both. `GET`/`PUT /api/notify`, `POST
  /api/notify/test`.
- *Settings* → *integrations* on the dashboard, starting with the address
  lists (`feeds.lists`): each with a dot for its state (loaded, stale,
  failed), its entries, when it was fetched and where from, and why one
  failed. Admins add one from a preset (Tor exits, Spamhaus DROP for IPv4
  and IPv6) or their own `https://` URL, and remove one; the change goes
  into tempeh.yaml and the list is fetched at once (`GET`, `POST
  /api/feeds`, `DELETE /api/feeds/{name}`, in the audit log). The README
  has a section *Address lists* with rules that use them.
- Changes made on the dashboard or through the admin API to hosts, routes,
  bot rules, rule modes and the pages' look go into tempeh.yaml itself
  (`write_config: auto`, when tempeh may write the file), so the file is
  what runs and either side can change either: a host written by hand can
  be taken out on the dashboard. Only the one setting's lines change, every
  comment, blank line and other setting stays, and the configuration is
  never written back whole (it holds values from the environment). Each
  change takes the file as it is now, under a lock, is loaded as tempeh
  would load it before it reaches the file, keeps the version before in
  `config-history/` (the newest 20) and puts what changed in the audit log
  (`config_diff`); YAML the edit cannot place safely is refused, never
  half written. The other workers on the data directory take a change up
  within `cluster.sync`. New keys for what had none: `bots.categories` and
  `rule_modes`. The pages editor saves to tempeh.yaml. Where tempeh may not
  write the file, changes stay in the data directory as before, and
  *Settings* says which it is.
  With `cluster.redis` a change also goes to the workers on other hosts,
  each of which makes it in its own tempeh.yaml (made once if it comes
  twice, caught up after a restart), and says in the audit log whether it
  could.
  What the data directory kept before tempeh wrote its file goes into it
  once, at the start, and out of the data directory, with what was taken
  and who had made it in the audit log.
  `./setup.sh` asks whether tempeh may write tempeh.yaml (yes by default):
  it then puts the file in `config/tempeh/`, hands that folder to tempeh's
  user with your group allowed to edit, and mounts it writable as
  `/config` (`TEMPEH_CONFIG`), the rest of `config/` staying read-only; no
  keeps the read-only file and sets `write_config: off`.
  `compose.yml.example` says how to do the same by hand.
- An audit log tempeh reads back: who changed what, who signed in, what
  was refused and what tempeh did by itself, for admins through
  the dashboard's *Audit* page, `tempeh ctl audit` and `GET /v1/audit`,
  with filters for the window, the kind (with counts), who, the route and
  any text; each row on the page opens to the whole record, and the page
  restacks its rows on a phone.
  Each worker writes its records at once to `audit.jsonl` next to
  `events.path` (`audit.path`, `audit.<node>.jsonl` with `cluster.node`),
  rotated at `audit.max_size_mb` (50) with one older file; a read takes
  every worker's file in the directory, newest first, and stops at the
  window's start, so nothing of it stays in memory. With `cluster.redis`
  the workers also share a stream of the last 50 000 records, so workers on
  other hosts show up. Every audit record, also as log shipping sends it,
  now says who acted (`actor`, `actor_type`: user, token, system,
  anonymous), its kind (`audit_kind`: change, sign-in, refused, automatic,
  view) and how it ended (`outcome`: success, denied, failure), whatever
  the console's log level. Newly on the audit stream: the scheduled Sigma
  sync when it changed the rules, reloads for `SIGHUP` or a changed file,
  and shared links opened as `view`. A bot rule's record names its action
  `bot_action`: as `action` it hid the route in the log systems.
- Older decisions read back from Loki, OpenSearch and Elasticsearch too,
  not only Graylog: `events.history.from: loki` reads what a `loki` output
  sent (the streams it labels, with `labels` for its static ones and
  `tenant` for `X-Scope-OrgID`), and `opensearch` or `elasticsearch` the
  index (`index`, a pattern or a list) that Vector, Fluent Bit, Logstash or
  Data Prepper fill from a `json` output, newest first by `time_field`
  (`@timestamp`). They sign in with nothing, a bearer token (an API key for
  Elasticsearch) or `user` with its password in `token`. Each matches the
  values of the fields it holds as tempeh does (action, address, status,
  score, country, ASN, shadow action, bot verified) itself, from the
  filters and from what a query requires: Loki in its stream selector and
  label filters, the index in a bool filter; tempeh runs the whole filter
  on what comes back. Loki is searched 30 days at a time, under its
  `max_query_length`. Checked against Loki 3.5 and 3.7, OpenSearch 2.19,
  3.8 and 3.9, and Elasticsearch 8.17, 9.5.3 and 9.5.6, with Vector
  writing the index.
  `include_event` now works on `json` and `loki` outputs as well, so those
  decisions keep their trace too. tempeh refuses a key of
  `events.history` that only another log system reads.
- Decisions older than the ring, read back from Graylog: with
  `events.history` (`from: graylog`, the URL, an access token from
  `env:` or `file:`, `tls_verify` and `ca_file` for an internal one), the
  dashboard offers *older, from Graylog* once the decisions in memory end,
  `tempeh ctl events -older` pages back, and `GET /v1/events/history`
  answers with a cursor. tempeh keeps none of them: it asks Graylog's
  search API when someone pages back, at most two searches at once, and
  runs the filters of `/v1/events` on what comes back. A decision read back
  says so and links to it in Graylog. By default it holds the fields the
  GELF output sends; `include_event: true` on the output sends the whole
  decision as `full_message`, so older ones keep their trace. Event records
  shipped to any output now also carry `country`, `asn`, `backend`, `api`,
  `api_operation`, `api_unknown`, `mcp_endpoint` and `bot_verifiable`.
  A missing token or CA file turns `events.history` off rather than
  stopping tempeh (the log, `ctl status` and the dashboard say why, and
  `tempeh check` finds it first), and a failed search shows its reason on
  the dashboard even behind a proxy that replaces 5xx pages.
- `unchecked` in an entry of `openapi.apis`: paths the document is not
  about, with what is below them, such as the API's own documentation
  pages (`[/api/docs, /api/redoc]`). Their requests are not checked against
  the document, and they no longer show as endpoints the document lacks,
  learned ones included. The dashboard's APIs page says so where an API has
  such endpoints. Changing `unchecked` (or `refresh`, `max_body`) keeps what
  tempeh learned of the API.
- Logins over more than `login.window`: the stats count each login
  endpoint's tries and failed tries, and the accounts of failed tries
  (pseudonyms), per minute and per day, as `logins`, `login_failures` and
  `login_accounts` in `/v1/stats`. The dashboard's *Logins* panel follows
  the window it shows (an hour, a day, all days) and names the accounts
  with the most failed tries; its accounts column stays the tracker's own
  window, which the rules judge by.

### Changed

- `notify` is taken up on reload, and a change made on the dashboard at
  once on every worker, where it needed a restart; the attack watch reads
  its threshold every minute. tempeh never sends alerts to link-local or
  cloud metadata addresses.
- apprise-api 2.0.2 in `compose.yml.example` and `setup.sh` (was 1.5.4);
  tempeh's requests work unchanged with it (checked: destinations sent with
  the message, the server's own, and a saved configuration with a tag).
- A reload takes up `feeds.lists`, which needed a restart: a list that
  stays keeps what it holds, a new one or one with another address is
  fetched at once, a removed one names no client from then on. tempeh no
  longer fetches a list from loopback, link-local or cloud metadata
  addresses (a list's address can now come from the dashboard), as for
  routes added there; such a list fails with why.
- The dashboard's sign-in (`dashboard.auth: oidc`) is one panel in the
  middle of the screen, with a filled button that names the provider's
  host (*Sign in with id.example.com*); a sign-in that went wrong says so
  on the same panel, with a red rule on top and the button again. The page
  *No access* now finds its styles when the dashboard sits under a path.
- *Settings* → *Status* says less and shows more: the workers each with a
  dot and their state, the version they run (yellow when it differs from
  the one you look at), when they started and their last heartbeat, with
  how they sync beside the heading (*Redis connected*, the interval, when
  this worker last synced; red when Redis does not answer). The rules and
  lists tempeh loads (Sigma sync, address lists, the ASN database, log
  outputs, older decisions) are a table with a state dot each, the
  upstream addresses have dots for their state and health check, the
  hosts served are a count that opens *hosts*, and where the data is kept
  is folded away. Each worker's heartbeat in Redis carries its version and
  start, and `/v1/status` lists them (`nodes`) with `cluster`; a worker on
  an older version shows as *unknown* until it is updated.
- The decisions search (`q=` of `/v1/events`, `/v1/events/history` and
  `/v1/events/summary`, the dashboard's search field, `tempeh ctl events
  -q`) takes Lucene's query syntax, the one many log systems read, with the
  field names log shipping gives a decision: words, phrases, `AND`, `OR`,
  `NOT`, `+` and `-`, parentheses, `field:value` (`country:(CN OR RU)`,
  `ip:203.0.113.0/24`, `path:/wp-*`), ranges (`status:[400 TO 499]`,
  `score:>=50`) and `_exists_:field`. Before, it was one piece of text
  searched for as typed; now words are separate, and as in Graylog OR is
  the default: `GET /admin` finds `GET` or `/admin`, `"GET /admin"` the
  phrase. A query that does not parse is a 400 saying why, where a long one
  used to be cut at 200 characters. Searching older decisions in Graylog,
  the fields Graylog holds as matched here go to it with the query, rebuilt
  from the parsed query, so a rare match no longer needs paging through
  every decision. With pseudonyms an address in the query finds the client
  by its pseudonym, as `ip=` does; a shared link's summary masks the
  addresses in its query, and a query that only leaves decisions out no
  longer picks a link's decisions.
- The dashboard's decisions search: the field takes the row, offers the
  fields as you type and a field's values after its colon (from the top
  lists and the decisions on the page), your last searches in an empty
  field, and `/` jumps to it. Under it stands how many decisions in memory
  match, with a button that searches Graylog for older ones, or why the
  query does not read; a typo no longer shows as a failed load retried
  every refresh, and a query still being typed (`country:`, a trailing
  `AND`, an open quote) waits for Enter. *syntax* opens examples and the
  fields, the filters from clicks are pills under the field, and the
  matches are underlined in the rows. On a phone the field no longer runs
  past the screen.

### Fixed

- In a decision's trace, pointing at the lower half of the country picked
  the network below it, whose hit area reached over the country; and the
  country was not underlined as a link. Links in the trace now reach only
  half way to the next row.
- The audit log named the proxy in front of the dashboard or the admin API
  as where a change came from, never the person behind it. With the proxy
  in `trusted_proxies`, `remote` is now the person's address, read from
  `X-Forwarded-For` as the edge reads it, and the new `peer` the proxy. The
  addresses lose the port (`remote` was `203.0.113.7:51234`), and with
  `privacy.addresses: pseudonymize` they are pseudonyms, as the privacy
  section always said: until now `remote` stayed the address.

### Security

- With `privacy.addresses: pseudonymize`, every request of a banned client
  recorded the address the ban holds in its decision reason (`ban … (ip
  203.0.113.50)`), next to the client's pseudonym, so the address reached
  `events.jsonl`, the Redis stream, log shipping, shared links and the
  escalation alert, and linked that day's pseudonym to it. The reason now
  names the ban's address or network by its pseudonym.
- With `listen.onion`, an MCP endpoint whose `clients` named the ULA range
  `fc00::/7` (a common container network) let in every onion visitor,
  since tor's circuit addresses lie in it: an internal MCP server with
  `auth: upstream` was open to anyone on Tor. A circuit now matches only a
  `clients` entry that names circuits, as `trusted_proxies` already never
  trusted one.
- Any client could leave an upstream address out for
  `upstream_fail_timeout`, one request per address: a body whose denied
  field (`__proto__` by default) came after the buffered part failed the
  upstream request, and that failure counted against the address. Sticky
  visitors were moved off it, traffic went to the others and then to
  backups, and the status showed the address down. A body that ends on the
  client's side (refused by the body limits, or no longer sent) now leaves
  the address in use.
- The image's SigmaHQ rules ran in shadow only until the first runtime
  sync, which the shipped config runs at the start: a rule unchanged in
  the archive since the build counted as running already, not as new, so
  it went straight to the mode its status gives. The first sync now counts
  the image's copies as new, so `new_rules: shadow` keeps them in shadow.
- An upgrade the reverse proxy refused never left the in-flight count:
  asked for `Upgrade: websocket, x`, a WebSocket server that takes a token
  list answers `101` with `websocket`, the proxy refuses the mismatch with
  502 without closing the answer, and the count stayed up until a restart.
  With `least_conn`, a client pinned by its sticky cookie could steer every
  new visitor off an address, and the status and metrics showed requests
  that were long done. Such a 101 is now refused before the proxy sees it,
  which ends its count.
- A `cidr` ban written IPv4-mapped (`::ffff:198.51.100.0/120`) was taken
  and listed as in effect but matched no client, since clients are looked
  up by their IPv4 address. It now bans its IPv4 network (`/24` here), as
  an `ip` ban already did for a mapped address; one shorter than `/96` is
  refused.
- Behind a `strip_prefix` route, a cookie the app set without a Path (or
  with an empty or relative one) on its answer to the bare prefix (`/api`,
  no slash after it) held for `/`, the browser's default for that address,
  and reached every other backend of the host: the app's session in
  another app's hands, which the cookie rewrite is there to prevent. Such
  a cookie now gets `Path=` the route's prefix.
- A reload still named nothing when it changed settings only a restart
  takes up, such as `login.endpoints`, `feeds.lists`, `swarms.enabled`,
  `state.max_clients`, `costs.learn`, `upstream_timeout`,
  `upstream_balance`, `notify` or the admin token: an operator who added
  login tracking or a blocklist feed was told nothing was pending while it
  never ran. The restart list now covers every setting a reload does not
  take up, by its path in `tempeh.yaml` (`state.max_clients`), and a test
  checks every setting of the configuration, so one added later counts as
  needing a restart until it is known to reload.
- With `cluster.redis`, a ban made on a worker that started before Redis
  answered (through the API, which answered 201, or for a repeat offender)
  went into its file only and was dropped once Redis answered, on every
  worker. Such a worker now refuses bans with 503 (*not shared yet*) until
  Redis does, as it already refused changes to tokens and the other tables.
- When Redis lost its data, the first ban (or token, bypass, host, route or
  offender change) a worker made before the next refresh replaced what the
  workers held: the store then held that one change, so every other ban,
  permanent operator bans included, was lifted on every worker, and the
  record tables and their files were cut down to it. A change after such a
  loss now gives the store the worker's bans or table first, as a refresh
  already did.
- With `privacy.addresses: pseudonymize`, one client could stop operators
  from acting on new clients by pseudonym for the rest of the day: every
  address in its `X-Forwarded-For` (some 5,000 per request) was remembered
  for resolving, and once 200,000 were, no client seen later resolved, so
  ban and forgive by pseudonym answered 400 and the counts shared through
  Redis were dropped for them. Header addresses are now pseudonymized
  without being remembered, and a full table pushes out its oldest
  entries instead of refusing new ones.
- A link to several decisions picked by an address named that address in
  its scope (*from 203.0.113.7*) despite `privacy.addresses:
  pseudonymize`: on the link's page, in `GET /v1/shares` for readers, in
  `shares.json` and in the audit log, next to the client's pseudonym. The
  scope now names the client by its pseudonym. And in a summary link, a
  network (`ip=203.0.113.7/32`) showed in full, where an address is
  masked; a network now shows no more than a masked address.
- With `privacy.addresses: pseudonymize`, tempeh's own console log still
  named clients by address in net/http's lines (*TLS handshake error from
  203.0.113.7:51234*), which any client triggers at will. Those lines now
  name the client by its pseudonym too.
- The sticky cookie (`sticky: cookie`) named an address by a hash of the
  cookie's name and the address's URL, with no secret: a visitor could try
  internal addresses against it (all of 10.20.0.0/16 on port 8080 in
  milliseconds) and learn where the upstream is, and compute the cookie for
  a backup or drained address. It is now a MAC under the key the workers
  share. Visitors stuck to an address move once after the update.
- With `privacy.addresses: pseudonymize`, repeat offenders stayed in
  `offenders.json` until it held 20,000, long after `forget`, under a
  pseudonym from a key that never changes: whoever later held the key file
  could recover their addresses, and through the ban's end time link them
  to that day's pseudonyms in archived events, although the docs said a
  finished day's pseudonyms point to no address even then. A client is now
  dropped once `forget` has passed after its last ban, checked every
  minute, and the docs and *Settings → Status* say what the second key
  keeps until then.
- After Redis lost its data, the version of each shared table counted up
  from 0 again, and a worker reloads a table only when its version is not
  the one it read last: reaching that number exactly, a worker missed a
  change (a ban, a removal) until the next one. A version now starts at a
  random number where there is none. And a worker whose last change was
  its first ban did not notice the loss before its next refresh, since it
  kept the version it read before writing; it now also counts an empty
  store as lost while it holds bans.
- Rule modes had the gaps bans had with `cluster.redis`: a mode set on a
  worker that started before Redis answered went into its file only and
  was replaced by Redis's once it answered (an enforce someone chose back
  in shadow), and after Redis lost its data the first mode set before a
  refresh replaced every other override on every worker. Rule modes now
  wait for Redis too (503 until it answers), and a change after a loss
  gives Redis the worker's overrides first. Bypasses get the same check
  after a loss.

## [0.13.0] - 2026-11-15

### Added

- Upstream addresses drained or put in maintenance, from Settings →
  Status (operators), `tempeh ctl servers` or `POST /v1/servers`. A
  drained address takes no new requests but those of visitors stuck to
  it, and finishes what it has in flight; one in maintenance takes none.
  An address is held in every upstream that has it, on every worker
  (`servers.json`, or the `servers` hash in Redis), optionally for a time
  after which it comes back with its slow start. Holding the last address
  of an upstream that takes new requests needs `force`; every address in
  maintenance answers 503. Status shows who holds it, since when, and how
  many requests it still has in flight; new metrics
  `tempeh_upstream_in_flight` and `tempeh_upstream_held`, and
  `tempeh_upstream_up` has a `backend` label, so an address in two
  backends is two series instead of one twice.
- Balancing per upstream and backend (`upstream_balance`, `balance:`):
  `least_conn` sends a request to the address with the fewest in flight
  for its weight (a response counts until it is done, a WebSocket until it
  closes); `slow_start` gives an address that comes back a share growing
  from a twentieth to all of it; `sticky: cookie` keeps a visitor on one
  address with a cookie naming it by a hash, the same on every worker and
  never forwarded, and `sticky: client` by the client's address with
  rendezvous hashing, so an address leaving moves only its own clients.
  Settings → Status and `ctl status` show each address's requests in
  flight and its share during a slow start.
- Timeouts per upstream, backend and route: `connect` (dial and TLS,
  default 30s), `response` (the response headers, default 60s; now
  timed per request, so a route waits longer than its backend on the same
  addresses), `read` (the visitor's request and body, in place of
  `limits.read_timeout`) and `idle`, which closes an upgraded connection
  (a WebSocket) that carried nothing either way for that long. Until now
  the wait for response headers was fixed at 60s and a silent WebSocket
  stayed open for good. `upstream_timeout` sets them for the main
  upstream, `timeout:` for a backend or a route.
- `strip_prefix` on a route with a `path`: the upstream gets the path
  without it (`/api/orders` as `/orders`, after the path of its URL), with
  `X-Forwarded-Prefix`, while rules and decisions keep the visitor's. What
  comes back gets it again: redirects to the site's own paths, and cookie
  paths (`Path=/` becomes `Path=/api`), so an app's cookies stay with its
  route instead of reaching the host's other backends. An app that knows
  its prefix is left alone. An API behind the route has its document
  fetched without the prefix and its paths counted from it.
- Routes by path, method or condition, and named backends. A key of
  `routes` takes one route, as before, or a list: the first route whose
  `path` (a prefix at segment boundaries), `methods` and `when` (CEL over
  the request as it arrived: `req.*`, `client.ip`, `country`, `asn`,
  `as_org`, `hosting`, `onion`, `tls.*`) all hold takes the request, and
  one that none takes is answered 404. `backends` are upstreams with a
  name that routes share, with one health check per address. A path under
  a route's as sent but not as normalized, or the other way round
  (`/api/..%2fadmin`), is blocked. Rules see `req.backend`, the route that
  took the request; decisions record it, and the dashboard, `/v1/events`,
  `ctl events`, `ctl share` and shared links filter by it. robots.txt and
  OpenAPI documents are fetched by the route a visitor's GET would take.
  New: `tempeh_route_misses_total`, `tempeh_route_errors_total`; routes
  and status list conditions and backends.
- Onion services: `listen.onion` takes the visitors tor passes on with
  `HiddenServiceExportCircuitID haproxy`, each named by its circuit.
  Every circuit is a client of its own: counts, reputation and rate
  limits go per circuit instead of per /64 (which holds every visitor),
  and a solved challenge clears its circuit only. Rules see
  `client.onion` and the country `T1`. A circuit is never trusted to
  forward, never escalated to the kernel, earns no repeat offender's ban
  (a new one costs nothing), and has no network; tor's TCP connection is
  not held against it. A connection without a
  PROXY header naming a circuit is closed, logged once a minute and
  counted in `tempeh_onion_refused_total`. The docs show the setup with
  tor's own defences, and list which browsers pass the challenge.
- Pseudonyms in place of client addresses (`privacy.addresses:
  pseudonymize`). The event log and its copies (the dashboard, the Redis
  stream, log shipping, shared links), the stats, the audit and own log,
  alerts, the counts shared through Redis and `offenders.json` name
  clients by a keyed hash, `ip-…`. The key changes every day and each
  day's is a hash of the day before's, which is thrown away, so a past
  day's pseudonyms point to no address; within a day every worker gives a
  client the same one. Filters take an address or a pseudonym, and an
  operator bans, forgives or allows a client by its pseudonym, which each
  worker resolves from memory for today and yesterday. Bans and the kernel
  blocklist keep the addresses they block.
- The labyrinth: `action: labyrinth` answers a crawler that takes what it
  was refused with pages of generated nonsense whose links lead to more of
  them, instead of a 403. The text comes from a word chain over tempeh's
  own corpus or `labyrinth.corpus`; an address always gives the same page,
  on every worker. The links are signed: whoever follows one gets the
  next page from tempeh, the upstream never sees it, and rules see
  `req.labyrinth`. An explicit block wins over it, it wins over a block
  by score. Never a verified search engine, and in auth requests a block.
  `labyrinth.delay` holds each page in a place of the tarpit's. New:
  the dashboard's *labyrinth* figure and tab, `ctl stats`, and
  `tempeh_labyrinth_pages_total`.
- Bans for repeat offenders (`state.offender_bans`, on by default). A
  client whose reputation reaches the penalty (300) is banned, its address
  or IPv6 /64, for 10 minutes, twice as long each time it comes back to
  it, up to 24 hours; clear of trouble for a week after its last ban, it
  starts over. The ban is an ordinary one: it holds behind a CDN too,
  reaches the kernel through `kernel.include_bans`, and lifting it or
  forgiving the client lets it start over. Private ranges, trusted
  proxies and verified crawlers are never banned. The count is kept in
  `offenders.json`, or in Redis.
- Browser checks in the proof of work (`challenge.checks`, `enforce` by
  default). The challenge page measures what a browser under automation
  gives away and sends it with the answer: `navigator.webdriver`, a
  headless Chrome, or the objects of automation tools refuse the answer;
  a page that does not agree with the request's headers (user agent,
  client hints, platform, language), software rendering, a Chrome without
  `window.chrome` or no findings at all get a second proof of work, four
  bits harder, which then counts. What privacy browsers change on purpose
  is left out. `shadow` only records, `off` measures nothing. New
  counters `tempeh_challenges_automated_total` and
  `tempeh_challenges_harder_total`.

### Fixed

- The audit log missed some changes. An admin API token asking for more
  than its role (a viewer's token banning) was refused without a record,
  where the dashboard recorded the same; a change whose handler panicked
  left none; a SigmaHQ sync and a test of the log outputs recorded that
  they ran but not what they did. Each now has its record: the refusal
  with the token, its role and the role needed; a panic as a 500 with the
  panic; a sync with the version, the counts of new, updated, removed and
  refused rules and their ids; a test with each output's result. A test
  now sends every route of the admin API and the dashboard that may
  change something and fails for one that leaves no record. It found
  `DELETE /v1/bypass/{host}` panicking in a server built without a bypass
  store, which now starts with one in memory.

### Security

- An attacker with many addresses could slow every request down with
  bans: each was checked against every ban, the expired ones included
  until someone listed them, and repeat offenders' bans had no bound, so
  enough IPv6 /64s made tens of thousands, each rewriting
  `bans.json` whole. A request is now looked up in an index (the same
  cost however many bans there are), expired bans leave the file within
  half a minute, repeat offenders' bans stop at
  `state.offender_bans.max_active` (5000) in effect and `per_minute` (60)
  new ones per worker, past which the reputation alone blocks
  (`tempeh_offender_bans_skipped_total`), and bans altogether at 50,000
  (`POST /v1/bans` answers 409).

## [0.12.0] - 2026-11-11

### Added

- *Settings* → *Status*, `tempeh ctl status` and `upstreams` in
  `/v1/status` list every upstream address, the main upstream's and the
  routes', with its weight or backup, its health check, whether this
  worker sends it requests, and for one left out why and until when.
- Weights, backups and health checks for several upstream addresses. An
  address takes `weight` (1 to 100: its share of the requests, spread
  out) and `backup` (only while every other is out). `upstream_health`,
  and `health` on a route, asks each address for a path every interval
  and leaves it out after `fall` failures in a row until it passed `rise`
  times, with the Host, port and statuses it names. The README names
  what to point it at behind nginx, HAProxy, Traefik and Caddy.
- Several upstream addresses. `upstream`, and a route's, takes a list of
  URLs that serve the same sites (`TEMPEH_UPSTREAM` comma separated).
  Requests take them in turn; an address that refuses, breaks or times
  out a connection is left out for `upstream_fail_timeout` (10s), and
  while every one is out the one out longest is tried. A request the
  address never got, and a GET, HEAD or OPTIONS without a body that got
  no answer, goes on to the next; a request with a body is never sent
  twice. tempeh logs when an address is left out and answers again, and
  `tempeh_upstream_up` on `/metrics` shows each one.
- Failed logins for apps and identity providers that answer a wrong
  password as they answer a right one. A login endpoint takes
  `success_status` (any other status below 500, but 429, failed),
  `failure_location` (a redirect back to the form) and `failure_body`
  (text in the first 64 KiB of the answer, for which tempeh asks for it
  uncompressed), beside `failure_status`. `idp: keycloak`, `authentik` or
  `adfs` fills in the account field and how the provider answers a
  failed login. `tempeh ctl why` shows a login attempt and whether it
  failed.
- Decisions by network and by API. `ip=` on `/v1/events` (and `-ip` on
  `tempeh ctl events` and `share`) takes a network as well as an address:
  `2001:db8:1::/64`, `203.0.113.0/24`. `api=` and `op=` pick an API's
  decisions, one operation's, or with `op=unknown` the requests its
  document lacks; on the dashboard an endpoint of the *apis* page and the
  trace's *api* line open them, and a link can share them.
- A link to several decisions takes every decision the filter picks in
  memory, the newest 10,000, where it took the newest 50. The same
  requests (site, method and path, status, result and reasons) share a
  line with how often they came, from when to when and from how many
  addresses, the most frequent first; up to 200 lines are kept, and the
  report counts the rest. The figures at the top count every decision.
  Links made before keep their report as it was.

### Changed

- quic-go 0.65.0 (from 0.64.1), a week after its release, for HTTP/3 at
  the edge. govulncheck finds nothing tempeh reaches.

### Fixed

- A path parameter with an encoded slash (`%2F`, as `encodeURIComponent`
  writes it) did not match its OpenAPI template: tempeh decoded the path
  before splitting it, so `/targets/ghcr.io%2Forg%2Fimage` had four
  segments, and `https%3A%2F%2F` lost a slash. Those requests counted as
  `api.unknown` (rule `api-unknown-endpoint`) and showed as endpoints
  'not in it' on the *apis* page. The path is now split first and each
  segment decoded on its own; a segment hiding `.` or `..` between
  encoded slashes still counts as the decoded path. Endpoints learned
  before stay listed as 'not in it' until the API learns anew (its
  settings change, or its saved snapshot goes).
- The dashboard's notes and paragraphs ran to half the width (72 or 65
  characters); they now use the full width, and the endpoint column of
  the *apis* page takes the room the table has.

## [0.11.0] - 2026-11-08

### Added

- Link previews and icons. A link to the dashboard pasted into a chat
  shows its name, a line and the logo (Open Graph tags with the image's
  full address), and the dashboard has a `favicon.ico` and an
  `apple-touch-icon.png` beside its SVG icon, for bookmarks and home
  screens. Without a sign-in its page is now a short sign-in page that
  sends the browser on at once, where it was a redirect, so the preview
  is not the provider's. A shared link's preview shows the open page's
  heading and message and the site's logo, served at
  `/.tempeh/share/logo` (tempeh's as a PNG, or a raster logo of yours).
- The names of the cookies tempeh gives visitors are configurable:
  `challenge.cookie` for the clearance (default `tempeh_clearance`) and
  `visitor_cookie.name` for the visitor cookie (default `tempeh_visit`),
  for example so they don't name what guards the site. Both apply on
  reload; `__Host-` and `__Secure-` names are refused.

### Changed

- Dependencies brought up to date, each released at least a week ago:
  cel-go 0.33.2, maxminddb-golang 2.9.0, and the indirect cel.dev/expr
  0.25.3, go.yaml.in/yaml 3.0.6 and protobuf 1.36.12; in the compose
  example and what setup.sh writes, Prometheus 3.15.1, Grafana 12.4.14
  and apprise-api 1.5.4 (the compose example used `latest`). govulncheck
  finds nothing tempeh reaches. mkdocs-material 9.8.1 waits until
  it is a week old.

### Fixed

- Behind a CDN or proxy in `trusted_proxies` that opens its own TLS
  connection to tempeh (Cloudflare with tempeh as the origin), the
  connection's TLS handshake, TCP SYN, HTTP/2 settings and round trips
  were taken for the client's. Every browser behind it got
  `ua_tls_mismatch` (rule `ua-tls-mismatch`, +40) and often
  `ua_h2_mismatch`. A request such a proxy forwards for another client now
  takes nothing from the connection, only `ja4_header` if set. Clearances
  and visitor cookies given to those clients end once, since they were
  bound to the proxy's JA4.

### Security

- Dependencies brought up to date, each released at least a week ago. Go
  1.27.4 (its net/http `MaxBytesReader` fix) builds the image, which now
  runs on distroless `static-debian13`: the debian12 images are frozen and
  no longer get CA certificates or time zone updates. golang.org/x/crypto
  0.59.0, x/sys 0.50.0, x/sync 0.25.0 and x/text 0.44.0;
  mkdocs-material 9.8.1 for the docs. In the compose example and what
  setup.sh writes: apprise-api 2.1.0 (2.0.2 carries an Apprise library
  open to a YAML alias bomb in configs), Grafana 12.4.15 (eight CVEs),
  Prometheus 3.16.0, Caddy 2.11.9 and Traefik 3.7.19 (both fix advisories,
  none reachable from the configs setup.sh writes). govulncheck finds
  nothing. Then also, ahead of the week: cel-go 0.33.4 (cost estimates of
  index, bind and distinct), x/net 0.63.0, maxminddb-golang 2.9.1,
  mkdocs-material 9.8.2 (a fix for its privacy plugin, which tempeh's docs
  do not use), and in the compose example and setup.sh haproxy 3.4.8,
  valkey 9.1.4 and nginx 1.30.7.
- An MCP endpoint's checks could be skipped with a path below it that
  turns into an OAuth path once `;parameters` are dropped or `\` is read
  as `/`, such as `POST /mcp/..;/.well-known/oauth-protected-resource`.
  tempeh took it for OAuth discovery and forwarded it with no token, any
  Content-Type, and no method, tool or rate check, while a router serving
  `/mcp/` hands it to the MCP server. Such a path is now the endpoint, and
  an OAuth path takes POST only as written; other spellings of it are
  read with GET only.
- With `cluster.redis`, a revoked API token (or a withdrawn share link,
  an ended bypass, a removed host, route or bot rule) could become valid
  again. A worker that started before Redis answered took the removal
  into its file only, and dropped it when Redis did; and since workers on
  Redis never wrote their files, a worker restarting after Redis lost its
  data filled it again from an old file. Such a worker now refuses those
  changes (503, *not shared yet*) until Redis answers; workers keep their
  files as Redis has them; and when Redis comes back without its data,
  the running workers give it these tables again, as they have them.
  *Settings → Status* says that changes wait for Redis.
- One client could hold the whole MCP message budget and lock every
  other client out of MCP with 503: each message reserved the full
  `max_body` of the 64 MiB until its answer was done, which made 256
  slots, as many as one address may have requests in flight. A message
  now reserves its `Content-Length` (else `max_body`) and keeps only its
  size once read, and one client (an address, or an IPv6 /64) may hold at
  most 4 MiB; beyond that it gets 429 itself.
- A JSON body in UTF-16 could hide denied keys (`__proto__` by default,
  and any of `deny_fields`) and nesting of any depth from the body
  limits: one character with a `0x22` byte in UTF-16 (`Ģ` is `22 01`)
  ended a string early for tempeh's byte scanner, while Jackson, or
  body-parser on a charset, read every key after it. JSON with NUL bytes
  (UTF-16 or UTF-32) is now refused as `json_encoding`, as XML with them
  already was.
- Viewers could read credentials from configured URLs: the key in the
  query of a log output's URL showed in `last_error` of `/v1/status` when
  the URL also had a password (net/http writes it as `user:***@`, which
  the string match missed), and an OpenAPI `spec` URL showed its user,
  password and query in `/v1/openapi` and the dashboard. Both are now
  shown without user, password and query, in the log too.
- A request for a host tempeh does not serve (answered 421) still fetched
  robots.txt and an API's document from the upstream under its name. A
  crawler-claiming client could push served hosts out of the robots.txt
  cache, so robots-txt-ignored stopped applying on them, and could decide
  which document a `*.` API checked every subdomain against, or keep it
  unloaded so nothing was checked. Only served hosts fetch now, and a
  `*.` API that fetches its document from the upstream names the served
  name it is fetched under in the new `document_host`.
- An HTTP/1.1 request head sent in small pieces (one byte per TLS record
  is enough, and no load balancer in front changes that) cost CPU
  quadratic in its size before any decision: the header-order capture
  split the whole head again on every read, about 0.3 s of CPU per
  connection. It now looks at each byte once.
- Once the per-key rate tables (MCP message rate, shared-link lookups,
  verified-operator rate) or the MCP session table were full, every new
  key went through the whole table under the lock all other clients wait
  on: a client with many addresses made each MCP message cost
  milliseconds and stalled everyone else's. A full table now drops idle
  entries at most once a minute, else the oldest of a few.
- Eight decoy values of the account field before the real one hid it from
  the login account counts: only the first eight names counted, while
  PHP, Rails and Django log in with the last value, so
  `login.account_failures` and `login.account_clients` stayed at nothing
  for the attacked account. Beyond eight values, the first and the last
  ones are now kept.
- An OpenAPI body check passed a key that differs from a declared
  property only in case (`{"role":"user","ROLE":"admin"}` against
  `enum: [user]`): the key counted as an additional property, while Go's
  `encoding/json` and .NET bind it to the property. Such a key is a
  violation now.
- A Web Bot Auth agent's key stayed trusted after it expired, until the
  hourly refetch, and for ever once the agent emptied its directory, it
  answered 404 or 410, or could not be reached: with a retired or leaked
  key, anyone could sign requests as that agent (ChatGPT agent by
  default) and skip the rules that spare verified bots. A key's `nbf` and
  `exp` are now checked when it is used, a directory that answers without
  it ends it, and an unreachable one keeps its keys for at most 24 hours.
- A reload kept what the edge, the admin API and the event log read at the
  start (`trusted_proxies`, `metrics_auth`, the event redaction,
  `never_escalate`, `fail_open` and more) and named none of it in its
  restart list: a proxy removed from `trusted_proxies` and reloaded (the
  shipped config reloads on every edit) could still set the client
  address through X-Forwarded-For, past a ban on itself. The restart list
  now names all of it, compared with what the process started with, so it
  keeps saying so on every reload until the restart.
- A SigmaHQ rule carrying the id of a local rule (tempeh's own, whose ids
  are public, or one in `sigma.paths`) replaced that rule on the next
  sync, since the synced set outranks `sigma.paths`, or removed it without
  notice if the copy was deprecated. Such rules are now left out of the
  sync, which names them (`refused` in `/v1/sigma/sync`, `tempeh ctl sigma
  sync`, the dashboard and the `sigma_sync` alert).
- The image build takes the SigmaHQ rules from the unsigned master
  archive as they are that day, and they ran in the mode their status
  gives: one critical rule matching everything on master would have
  blocked every request in every image built then, without the shadow
  phase the runtime sync gives new rules. The image's SigmaHQ rules
  (`rules/sigma/sigmahq`) now run in shadow mode until the runtime sync
  brings them; `sigma.overrides` or a mode set at runtime enforces one
  before that.

## [0.10.0] - 2026-11-07

### Added

- Where the data is kept: *Settings → Status*, `tempeh ctl status` and
  `storage` in `/v1/status` list each kind of state (bans and rule
  modes, hosts and routes, tokens, counters, correlation counts, the event
  log, past days, learned API endpoints, uploads, keys) with whether it
  lives in files (and which), in Redis (and which keys) or only in
  memory, and a note where that loses it on a restart.
- Sigma correlation rules, inline: `event_count`, `value_count`,
  `temporal` and `temporal_ordered` count what other rules matched, per
  `group-by` (a client, counted per /64 for IPv6; a host; any field) over
  a `timespan`, and match on the request that crosses the condition. The
  rules they count are found by `name` or `id` across all layers and stay
  quiet unless `generate: true`; a correlation whose rules are missing is
  reported by `tempeh check` and `sigma lint`. A counted rule that needs
  the response status defers the correlation to the response phase. The
  counts live in memory, bounded, survive a reload that keeps the rule,
  and with `cluster.redis` every worker adds the others' counts to its
  own.
- HTTP/3 at the edge (`listen.http3`): QUIC on the UDP side of the HTTPS
  port, announced with `Alt-Svc` on HTTPS answers, through the same rules,
  limits, challenges and body checks, with the JA4 of the QUIC handshake
  (`q…`). No 0-RTT (replayable); above `listen.http3_retry` new
  connections a second (200), a client proves its address with a Retry
  first. Every worker binds the port with `SO_REUSEPORT`, so a rolling
  update keeps HTTP/3 up; a draining worker stops announcing it. New
  dependency: [quic-go](https://github.com/quic-go/quic-go) v0.64.1 (with
  quic-go/qpack), for QUIC and HTTP/3.
- Privacy Pass in place of the challenge (`challenge.private_tokens`):
  with issuers set, a challenge is a 401 with a `PrivateToken` challenge
  per issuer and the challenge page as its body. Safari on iOS and macOS
  fetches a token (Apple's Private Access Tokens) and sends the request
  again; tempeh verifies it (type 2, Blind RSA with RSASSA-PSS SHA-384,
  checked against RFC 9578's test vector), lets it through and sets the
  clearance cookie. The redemption context binds the token to the client
  like a challenge, and a token counts once. Other browsers solve the
  proof of work as before. The issuers' keys come from their directories,
  hourly; `tempeh_private_tokens_redeemed_total` and `_refused_total` on
  `/metrics`. Standard library only.
- The proof of work grows with the score: one bit more, twice the work,
  for every `challenge.difficulty_step` (20) points of the request's
  score, up to `challenge.max_difficulty` (`difficulty` + 4). A person
  pays it once per clearance, a scraper rotating addresses for each, and
  more the worse its requests look. Auth requests carry it in the page
  ticket; the decision's reason names the bits above `difficulty`.
- IPv6 networks: besides each /64, tempeh counts each IPv6 client's
  network (`swarms.network_prefix`, the /48), on every host and with
  `cluster.redis` on every worker, so a client rotating through its /64s
  doesn't start each one clean. `client.net`, `client.net_rate_1m`,
  `client.net_clients_1m` (its /64s), `client.net_alike_rate_1m` and
  `client.net_alike_clients_1m` (those that look like this client) and
  `client.net_penalty`, in the trace and the dashboard. The default rules
  `network-rotation` (8 look-alike /64s in a minute, in a hosting network
  or from a client that never came back; scores 30) and
  `network-reputation` (a penalty of 250 across 3 /64s; challenge) watch,
  in shadow mode.
- The HTTP/1.1 header order: tempeh reads the head of each HTTP/1.1
  connection's first request itself, on both listeners, as net/http keeps
  neither the order nor the letter case of header names. `h1.header_order`
  (as sent), `h1.fingerprint` and `h1.host_first` for rules, in the trace,
  `tempeh ctl why`, the event log and the dashboard's *Make a rule from
  this*. Not through a trusted proxy, whose order it would be. The default
  rule `browser-host-not-first` scores 20, in shadow mode, for a browser
  User-Agent whose first header is not `Host` (RFC 9110, 7.2). A fuzz
  target compares what tempeh reads with what net/http does, and found
  that lines ending in a bare `\n` were read otherwise.
- API discovery: for each API in `openapi.apis`, tempeh learns the
  endpoints its clients use from the requests the upstream answered with
  2xx or 3xx: method and path, ids made parameters, query parameters,
  content types and the shape of JSON and form bodies, with types and
  formats. Endpoints the API's document lacks are marked; `spec: none`
  learns for an API without one. The dashboard's new *apis* page, `tempeh
  ctl openapi <api>` and `GET /v1/openapi/endpoints` list them, and
  `-draft`, `GET /v1/openapi/draft` and the page's download write them as
  an OpenAPI 3.1 document to check and give tempeh as the API's document.
  Each worker saves what it learned every minute and when it stops
  (`openapi-learned/<node>.json` next to the bans, or Redis), carries on
  from it after a restart, and lists what all workers learned. Bounded to
  1000 endpoints per API.
- API requests checked against the API's OpenAPI document (`openapi.apis`):
  tempeh finds the document on the upstream by itself (`/openapi.json`,
  `/api/openapi.json`, `/swagger.json`, `/v3/api-docs`, ...), or takes a
  path, URL or file, and fetches it again every `refresh`. OpenAPI 3.0
  and 3.1, JSON or YAML. Endpoints and methods it doesn't have, path,
  query and header parameters and JSON or form bodies that don't match
  their schemas, and fields the API never asked for become `api.unknown`
  and `api.violations` for the rules, with `api.name`, `api.operation`
  and `api.body_unchecked`. Bodies are read whole up to `max_body` (1M)
  to be checked, compressed ones too. The default rules
  `api-unknown-endpoint` and `api-schema-violation` block, in shadow
  mode. The trace and the dashboard name the operation and each
  violation; `tempeh ctl openapi` and `GET /v1/openapi` show where each
  document was found.
- API tokens with a role: `tempeh ctl tokens add <name> -role viewer|operator|admin [-ttl 90d]`,
  `/v1/tokens` and the dashboard's *Settings* (admins) make one for each
  script or companion, which can do on the admin API what its role may.
  Only a hash is kept (`tokens.json`, or Redis), so a token is shown once;
  every worker takes it, `-ttl` ends it by itself, `tokens rm` takes it
  back, and the audit log names it for every change.
- Signing in to the dashboard with OpenID Connect (`dashboard.auth: oidc`,
  `dashboard.oidc`): Authentik, Keycloak, Entra ID, Google and others,
  with the authorization code flow and PKCE, and the ID token checked
  against the provider's keys, without a login proxy in front. A sign-in
  is a signed cookie every worker accepts (`dashboard.key`, or the
  cluster's) and lasts `oidc.session` (8h); *sign out* in the footer.
- Roles on the dashboard (`dashboard.roles`): `viewer` reads, `operator`
  also bans, bypasses, sets rule modes and shares decisions, `admin` also
  changes rules, Sigma rules, hosts, routes and bot rules. People get them
  by group, user name or email address, from the provider's ID token or,
  behind a login proxy, from `dashboard.groups_header`. Without roles a
  login proxy lets in admins, as before, and OIDC viewers. The page offers
  only what the role may do, the audit log names the role of every change,
  and sign-ins go to it too.
- The HTTP/2 fingerprint: when tempeh terminates TLS, it reads the first
  frames of each HTTP/2 connection (settings, window update, priorities)
  and the pseudo-headers and headers of its first request, in order.
  `h2.fingerprint` (in Akamai's format), `h2.settings`,
  `h2.window_update`, `h2.priorities`, `h2.pseudo_order` and
  `h2.header_order` for rules; in the trace, `tempeh ctl why` and the
  event log. `client.ua_h2_mismatch` says a browser User-Agent names an
  engine whose pseudo-header order the connection does not have; the
  default rule `ua-h2-mismatch` scores 20, in shadow mode, and the bot
  score gains 30.
- Fuzz targets for everything tempeh parses from clients: the ClientHello
  and its reassembly, the saved SYN, PROXY protocol headers, request bodies
  (also gzip-compressed), MCP messages, the structured fields of message
  signatures, paths, hosts, the challenge's redirect target and robots.txt.
  Each checks a property beyond not crashing (see *Development*).
  `scripts/fuzz.sh` and `make fuzz` run them all.
- A spool for log outputs: with `spool_mb` an output keeps its records on
  disk (`logging.spool_dir`, by default `logspool` next to
  `state.bans_file`) until they were delivered, so an outage or a restart
  loses nothing until the spool is full, and then the oldest records.
  `tempeh ctl status` and `/v1/status` say how many wait;
  `tempeh_log_spool_records` and `tempeh_log_spool_bytes` on `/metrics`.
- The decisions by AI bot (with whether its claim held), MCP call, client
  category and response: a row of *AI bots and agents*, *MCP calls*,
  *Clients by category* or *Responses* on the dashboard shows them, and
  `/v1/events`, `tempeh ctl events` and shared links take `bot`,
  `verified`, `mcp`, `category` and `status`.
- The bot operators' address lists in the status (`bot_lists` in
  `/v1/status`, *bot address lists* on the dashboard, `tempeh ctl status`):
  how many loaded, how old, and which the last download did not get.

### Changed

- Sigma rules a request cannot match are no longer evaluated: tempeh works
  out the literals each rule requires (strings, wildcard parts, a literal
  every match of a regex has) and finds those of all rules in one
  Aho–Corasick pass per field and request. What matches is unchanged; a
  test and a fuzz target compare every rule with and without it. With
  the SigmaHQ rules, evaluation takes about 30% less time.
- Every admin API call takes a role, as on the dashboard: the read token
  is a viewer, the admin token an admin. A valid token whose role does not
  suffice (the read token on a change) now gets 403 instead of 401.
- The HTTPS listener terminates TLS in tempeh's own listener and hands the
  connections to net/http, which serves HTTP/1.1 and HTTP/2 on them as
  before (handshake timeouts, `Request.TLS`, the reply to plain HTTP on
  the HTTPS port). New dependency: `golang.org/x/net` (only its HPACK
  decoder); `golang.org/x/sys`, `x/sync` and `x/text` move to the versions
  it needs.
- A bot's claim is *verified*, *not verified* (the operator documents a
  check and it failed) or *unverifiable* (tempeh has no check for it), where
  the lists said *unverified* for both of the last two.
- The Valkey that `./setup.sh` runs for a cluster is pinned to 9.1.3
  (`valkey/valkey:9.1.3-alpine`), where it took the latest 8.

### Fixed

- A robots.txt with a `User-agent:` line that names no bot (empty, or only
  `/`) stopped tempeh: reading it panicked in the goroutine that loads the
  file, at the first request to that host with a crawler's User-Agent,
  which anyone can send. Such a line now
  names no bot and keeps the group going, as crawlers read it.
- An XML body with a NUL byte was refused for the NUL even when something
  before it (a document type declaration) broke a limit first, so its
  reason depended on how the client cut its writes. The first violation
  in the body is now the reason, however it arrives.
- A Host header with an IPv6 zone (`fe80::1%eth0`), whose zone can hold
  any character, counted as a host name in rules, stats and logs. It is
  now no host name, like other junk headers.
- A CEL rule added with `rules:` around it, as copied from a policy file,
  was stored wrapped twice and failed to load with "rule without id". It
  is now stored as the rule alone.
- An added rule that does not load was in no list, so it could be neither
  seen nor deleted in the dashboard. *Rules* now shows it first, with why,
  and with *edit* and *delete*.

## [0.9.0] - 2026-11-03

### Added

- Sharing a decision: a link for someone without the dashboard, such as the
  visitor who was refused, to a report of one request at
  `/.tempeh/share/<token>` on its site. The summary says what happened and
  why with the address masked; the technical detail adds the full address,
  user-agent, JA4, score and signals. Headers, cookies and query values are
  never in it. A link opens once (or as often as chosen) until it expires,
  and only on a click, so link previews do not use it up. Made with the
  dashboard's share button, `tempeh ctl share` or
  `POST /v1/events/{id}/share`, listed and withdrawn under *Settings*,
  with `tempeh ctl shares` or `/v1/shares`; `share.enabled`,
  `share.max_ttl`.
- Several decisions in one shared link: the decisions a filter shows (a
  client, a network, a country, a path, a host, a search), the newest 50 at
  most, as one report with what they share and a line per request. The
  share button beside the search, `tempeh ctl share -ip …`, `POST /v1/shares`.
- The page editor previews the shared link's pages, and their heading,
  message, button and expired-link texts are `pages.texts` (`share_*`),
  in every language tempeh speaks.
- Bot management: the dashboard's *bots* page, `/v1/bots` and
  `tempeh ctl bots` allow verified bots, allow only them, challenge or block
  a whole category (search engines, AI crawlers, SEO crawlers, tools, ...),
  kept in `bots.json` and shared by all workers. The page lists the bots
  that came with their verified and unverified requests.
- `client.bot_score`: how likely a request is automated, 0 to 100, for
  rules, the trace and `tempeh ctl why`; the bots page shows the requests by
  score band.
- The protection shield: a gold rim while tempeh enforces, red while it
  doesn't, filled while everyone is challenged. Its menu says what is in
  effect and what each choice does.
- Routes to other upstreams from the dashboard (*Settings* → *Upstreams*),
  `/v1/routes` and `tempeh ctl routes`, kept in `routes.json` and shared by
  all workers. The hosts list says where each name goes: the local proxy or
  a route's upstream. The form takes a site and its server, an address or a
  URL; a server given as an address is asked for the site and checked for
  its certificate, as a CDN does with an origin. A line under the form says
  what the route will do, and warns when the server is the site itself.
- A button back to the top on phones, once the page is a screen down.
- `hide_response_headers`: tempeh takes `Server`, `X-Powered-By`,
  `X-AspNet-Version`, `X-AspNetMvc-Version` and `X-Generator` out of every
  upstream response, so the outside does not learn the software and version
  behind it. `[]` keeps them.
- The load balancer configurations are hardened: Caddy drops its `Server`
  and `Via` headers, Traefik no longer checks for updates or sends usage
  data, HAProxy caps connections and never hangs on stop, and the demo
  nginx hides its version.
- Log outputs can be checked: `tempeh ctl status` lists each with its state,
  counts and last error, and `tempeh ctl logs test` (`POST /v1/logs/test`)
  sends each a test record and says whether it arrived. A reload that finds
  `logging`, `listen`, `admin.listen`, `dashboard.listen` or `cluster`
  changed says that only a restart takes it up, instead of saying nothing.
- Seamless updates: on SIGTERM a worker drains for `listen.drain` (5s),
  answering and closing each connection after its answer, with `/healthz`
  saying draining, before it closes its listeners. `scripts/rollout.sh`
  waits `ROLLOUT_SETTLE` (10s) between workers for the load balancer to take
  the last one back, and `deploy/lb.conf` gives up on a gone worker after
  500ms instead of 2s.
- HTTP statuses carry their names in the dashboard and `tempeh ctl why`:
  "403 Forbidden", "4xx client error".
- A rule from a decision: the trace's third button opens a row of its
  values (client, network, country, host, path, method, user agent, JA4,
  category, bot, swarm, MCP endpoint). Click the ones to match, pick block,
  challenge, tarpit or allow, and test the rule or add it in shadow.
- The decisions' columns can be chosen (status, host, category, bot score,
  cost, JA4, worker; time, score, client, request and reason), kept in this
  browser. Columns without room are left out instead of the table
  scrolling. The host column is as wide as the name, up to 22 characters.
- A decision's trace has two icon buttons: one copies the `tempeh ctl why`
  command, the other the whole trace as that command prints it
  (`GET /v1/events/{id}/trace`).
- On screens 1800px and wider the dashboard grows to 2200px: the decisions
  get most of it, their reasons more room, and the top lists four columns.
- The decision search finds a request id and a JA4, as does
  `tempeh ctl events -q`. A JA4 in a trace or in the top list is a link that
  searches for it.
- MCP endpoints with a URL per server: a `*` in `path` or `oauth_paths`
  stands for one segment (`/servers/*/mcp`). A partial wildcard (`/mcp*`)
  is refused when the configuration is loaded instead of matching nothing.
- Change the hosts served without a restart: the dashboard's *Hosts* section
  `/v1/hosts` and `tempeh ctl hosts` add and remove names, kept in `hosts.json` and shared by
  all workers; a reload takes up `hosts` from tempeh.yaml.
- *Hosts not served* on the dashboard's settings page: the names tempeh
  refused in the last 24 hours because they are not in `hosts`, busiest
  first, with a `hosts:` line to copy. A name served since leaves the list
  at once; guesses can be hidden in this browser.
- Toasts at the foot of the dashboard say how every change went; a failure
  is red and stays longer.
- A documentation site built from README.md with Material for MkDocs
  (`scripts/docs.sh`, `docker build --target docs`). It loads nothing from
  elsewhere: font, search and diagrams come with it. `setup.sh` offers to
  host it, on 127.0.0.1:8000 or through tempeh under a name of its own;
  `compose.yml.example` has it as the `docs` profile. Pages live at
  `/architecture/` and link relatively, so the site also works under a
  path such as `/docs/` (`DOCS_SITE_URL` for its 404 page). Diagrams and
  screenshots open larger on a click; the drawings of the request path,
  the auth requests and a decision are diagrams instead of text.

### Changed

- Built with Go 1.27 (1.27.3 in the image); `go.mod` asks for 1.27.
- The pages tempeh shows visitors wear tempeh's look by default: its
  colors, logo and name. `pages.logo: none` and `site_name: ""` take them
  off.
- The error pages' link to the start page is a button, like the shared
  link's.
- `dashboard.user_header` can come from `.env` (`TEMPEH_DASHBOARD_USER_HEADER`),
  since not every login proxy is Authentik; `setup.sh` writes it there.
  Without a header, or when the proxy sends none, changes are by
  `dashboard.default_user` (`dashboard`, or `TEMPEH_DASHBOARD_DEFAULT_USER`)
  instead of being refused.
- tempeh calls itself an identity-aware security gateway, not a request
  firewall: it terminates TLS, routes to upstreams and serves MCP endpoints
  as much as it filters.
- `./setup.sh` asks how tempeh should run on a host and writes compose.yml,
  config/tempeh.yaml, the load balancer's configuration and .env: a single
  instance or a cluster of 2 to 9 workers, workers on several hosts sharing
  their state through Valkey, where TLS ends (at tempeh with a certificate
  folder or self-signed, at Caddy with automatic certificates, or at a proxy
  such as Cloudflare in front), the load balancer, the upstream and an
  existing Docker network to join, ports, site names, the dashboard, GeoIP,
  kernel blocking, Prometheus and Grafana, and alerts. `--defaults` takes
  every default.
- HAProxy (3.4.7) is the default load balancer: it checks every worker's
  `/healthz` each second and takes a draining worker out before it stops.
  nginx, Traefik and Caddy are in `deploy/lb/` as alternatives.
- **Upgrade note:** `compose.yml` is now `compose.yml.example`, and
  `deploy/lb.conf` is `deploy/lb/nginx.conf`. Git no longer tracks
  `compose.yml`, so a pull removes the one in your checkout: copy it aside
  first, or run `./setup.sh` afterwards. `scripts/rollout.sh` finds the
  workers in compose.yml by itself (`tempeh`, `tempeh-*`).
- **Upgrade note:** HAProxy and Caddy check each worker's `/healthz` on the
  admin port, so `admin.listen` has to be `":9000"` (unpublished), not
  `127.0.0.1:9000` as the "Behind your reverse proxy" example had it; with
  that, every worker looks down. A cluster worker on loopback now warns at
  startup.
- A host not in `hosts` gets the *page not found* page in a browser instead
  of a line of text.
- `hosts` and `routes` in tempeh.yaml are taken up by a reload; they needed a
  restart.

### Fixed

- The page editor's preview tabs (blocked, error, …) fell back to the
  challenge after any click elsewhere on the page.
- The shared link's previews follow the editor's light/dark choice, and
  the shared links table no longer breaks its short columns letter by
  letter.
- The docs' own stylesheet and scripts are no longer cached for a day: a
  browser that kept last version's `extra.css` showed an empty box instead
  of the enlarged diagram. They are revalidated (304) on every load; only
  Material's files with a hash in their names are kept.
- tempeh never listens with Multipath TCP: Go 1.24 and later do by default
  where the kernel has it, and CVE-2026-98432 (a Linux TCP use-after-free,
  remote root) was shown through an MPTCP listener. The edge, the admin API
  and the dashboard turn MPTCP off; `godebug multipathtcp=0` in `go.mod`
  keeps it off for any other socket. The kernel still needs its fix.
- Security (from an audit of this release):
  - A spelling of an MCP path that only some routers take for it
    (`/admin/..;/.well-known/oauth-protected-resource`) no longer skips
    challenges and attack mode for what other routers take for `/admin`:
    only the path as written is spared them. The endpoint's checks still
    apply to every spelling.
  - Routes added at runtime can no longer reach cloud metadata through a
    name (`169.254.169.254.nip.io`), loopback, or tempeh's own ports on its
    host (the dashboard without its login). Names are checked when the route
    is added and every connection when it is made.
  - A gzip or deflate body that decompresses to more than 100 times its
    size is refused before it is inflated in full (`limits.body.compression`),
    not after 64 MiB.
  - Without `dashboard.hosts`, the dashboard answers an address or
    `localhost` only, so a page using DNS rebinding cannot read it.
  - Shared links: at most 30 pages a minute per client and the per-client
    cap, a token nobody made refreshes the store at most once a second, and
    no link for a request to a name tempeh does not serve.
  - Headers the upstream could take for tempeh's own spelled with `_`
    (`X_Real_IP`), and from untrusted peers `True-Client-IP`,
    `CF-Connecting-IP`, `X-Original-URL` and the like, no longer reach it;
    nor does `Upgrade: h2c`.
  - In auth-request mode, only a challenge's actual answers pass unjudged;
    the Traefik and Caddy examples keep `/.tempeh/auth` from visitors.
  - Log output URLs in the status are shown without their query, also in
    the last error.
  - `tempeh ctl` shows bidi overrides, zero-width characters and line
    separators from requests as escapes, as the dashboard does.
- Dashboard actions failed behind a proxy that renames Host, and when the
  dashboard itself is behind tempeh: its action header is now
  `Tempeh-Action`, which tempeh's edge doesn't drop like the client's
  `X-Tempeh-*` headers.
- An authorization server's token or registration endpoint in an MCP
  endpoint's `oauth_paths` refused POST with "OAuth metadata is read with
  GET"; only the documents under `/.well-known/` are GET only now. An OAuth
  path below the endpoint's own (`/mcp/oauth`) was checked as an MCP message;
  it wins now.
- A blocked form post or a page a service worker fetched got a line of text
  instead of the blocked page; every document a browser shows gets the
  page now. tempeh's pages and the dashboard send `Cache-Control:
  no-transform`, so a CDN injects no scripts the CSP would refuse.
- Unban, stop serving and the other buttons that ask "sure?" lost the
  question when the dashboard refreshed in between, and with several workers
  a removed entry could come back until the next sync. Both hold now.
- Dashboard tables no longer scroll sideways: hidden labels and the wider
  hit area of links reached past their edge, wide tables drop columns
  earlier, and on phones host names break only after a dot. Paging a list
  brings its top back into view.
- A request for a host not in `hosts` no longer adds to the client's
  reputation, so a missing name can't get a visitor blocked on the sites that
  are served. Such hosts no longer take the per-host stats slots either.

## [0.8.0] - 2026-11-02

The first release with a changelog, under the MIT License. It sums up all of tempeh by then, the releases before it included.

### Added

**Identity**

- JA4 TLS fingerprints from the raw ClientHello, header-set hashes, a TCP
  stack fingerprint, and a check that the User-Agent fits all of them.
- Verification of crawlers and AI agents against their published address
  lists, reverse DNS and Web Bot Auth signatures.
- Client signals that are hard to fake: header order, round trips and return
  visits.
- Countries from a proxy header or a GeoIP database, and networks from an ASN
  database, as `client.country`, `client.asn`, `client.as_org` and
  `client.hosting`. `tempeh geoip sync` downloads both.
- Address lists such as Spamhaus DROP or the Tor exits, as `client.feeds`,
  refreshed on a schedule. The last good copy stays when a download fails.

**Decisions**

- Risk scoring with CEL policies and SigmaHQ rules, 37 default policies, and
  scores below zero for a bonus instead of an allowlist entry.
- Allow, challenge, tarpit and block, each with a recorded reason.
- Proof-of-work challenges, a wait for browsers without JavaScript, and
  clearance cookies bound to the client. Challenge, blocked and error pages
  wear the site's look.
- Rate limits in any rule: `rate: {limit: 10, window: 1m}`, per client or per
  a CEL expression.
- Credential stuffing protection across accounts, clients and swarms, before
  the upstream hashes a password. Accounts are kept as pseudonyms, and the
  default rules start in shadow mode.
- Swarms: scrapers that spread over many addresses are seen and banned as one.
- Costs: what each route costs the upstream, as a signal for rules.
- Checks of their own for MCP endpoints, robots.txt enforcement for crawlers,
  and inspection of request bodies while they stream.
- Shadow mode, per-rule modes, `simulate` replays and `sigma test` dry runs.
- Bypass and under attack, for one host or all of them, from the dashboard or
  `tempeh ctl`. Both end by themselves.

**Running it**

- Reverse proxy mode with routes to external upstreams, per-site TLS
  certificates picked by SNI, and `upstream_tls_verify` for upstreams with
  expired or self-signed certificates.
- Auth requests for nginx `auth_request`, Traefik `forwardAuth` and Caddy
  `forward_auth`.
- `hosts`: the names tempeh serves. Others get 421 instead of reaching the
  upstream's default site.
- Several workers without downtime through a shared data volume, or across
  hosts through Redis or Valkey.
- Kernel blocking with nftables through a separate `tempeh enforce` container.
- Alerts through Apprise, and log shipping to syslog, GELF, Loki and JSON-lines
  collectors.

**Reporting**

- A built-in dashboard: traffic, decisions with their trace, top lists, swarms,
  routes, logins, bans and an editor for the pages.
- Filters by client, rule, country, network and path, with what the matching
  decisions add up to: busiest paths, rules, user agents and responses.
- Actions on the dashboard behind `dashboard.actions`: rule modes, bans,
  forgive, always allow, policies, Sigma rules, bypass and under attack.
- Statistics kept per day for good, and *Saved*: what tempeh kept from the
  upstream.
- Prometheus metrics, a provisioned Grafana dashboard, a JSON stats API and a
  JSONL decision log.

## [0.7.0] - 2026-11-01

### Added

- In front of a proxy's TLS sites without touching them: tempeh names the
  site in the handshake upstream.
- Routes that send a host to an upstream of its own.
- *Saved*: what tempeh kept from the upstream.
- Statistics kept per day for good.
- Bypass: enforcement off for a while, for one host or all of them.
- Changes from the dashboard behind `dashboard.actions`, and a dashboard
  that updates in place.

## [0.6.0] - 2026-10-30

### Added

- Error pages when the upstream does not answer, and in place of its
  errors.
- A generated certificate to start with.
- Signals scrapers cannot fake: header order, the TCP stack, round trips and
  return visits.
- State shared across hosts through Redis: counters, swarms, bans, rules,
  keys and decisions.

### Security

- `/.tempeh/../x` is judged as the request it is: in auth mode only the
  challenge's exact path passes.
- A compressed body tempeh cannot decompress is refused, not passed on
  uninspected.
- Secrets are redacted in URLs inside parameters, in the Referer, and in
  headers named like secrets.
- A Web Bot Auth signature is bound to the TLS server name, and a nonce is
  taken once per cluster.

## [0.5.0] - 2026-10-29

### Added

- Auth requests for nginx `auth_request`, Traefik `forwardAuth` and Caddy
  `forward_auth`.
- A wait in place of the challenge for browsers without JavaScript.
- Challenge and blocked pages in the visitor's language.
- A certificate per site, picked by SNI, and renewals picked up.

## [0.4.0] - 2026-10-28

### Added

- Swarms: scrapers that spread over many addresses are seen and banned as
  one, and `tempeh ctl` lists them.
- Costs: what each request costs the upstream.
- Challenge and blocked pages that wear the site's look.

## [0.3.0] - 2026-10-27

### Added

- Several equal workers, updated without downtime.
- Request bodies inspected while they stream, and SigmaHQ rules kept
  current.
- A rule tester on the dashboard, against the logs or a pasted request.
- A proof-of-work challenge for the grey zone.
- Verification of AI bots and agents, and the two told apart.
- Checks of their own for MCP endpoints.
- Crawlers held to the site's robots.txt.

### Security

- MCP endpoints, Web Bot Auth and the dashboard hardened.

## [0.2.0] - 2026-10-26

### Added

- A read-only web dashboard, with countries and flags, paging, a filter by
  host and a search of the decisions.
- Data kept across restarts.
- A guide for running behind a reverse proxy.

## [0.1.0] - 2026-10-25

### Added

- An inline reverse proxy that scores each request with CEL policies and
  SigmaHQ rules, and allows, tarpits or blocks it.
- Sigma rules added at runtime, a mode per rule (enforce, shadow, off), and
  Grafana reporting.
- Kernel blocking: `tempeh enforce` applies the blocklist with nftables.
- Alerts through Apprise.
- Log shipping to syslog, GELF, Loki and JSON-lines collectors.

### Security

- The fixes of three reviews: detection bypasses, memory growth, metrics
  encoding, crawler verification, slow clients and redaction.

[Unreleased]: https://github.com/0x3e4/tempeh/compare/v0.55.0...HEAD
[0.55.0]: https://github.com/0x3e4/tempeh/compare/v0.54.0...v0.55.0
[0.54.0]: https://github.com/0x3e4/tempeh/compare/v0.53.0...v0.54.0
[0.53.0]: https://github.com/0x3e4/tempeh/compare/v0.52.0...v0.53.0
[0.52.0]: https://github.com/0x3e4/tempeh/compare/v0.51.0...v0.52.0
[0.51.0]: https://github.com/0x3e4/tempeh/compare/v0.50.1...v0.51.0
[0.50.1]: https://github.com/0x3e4/tempeh/compare/v0.50.0...v0.50.1
[0.50.0]: https://github.com/0x3e4/tempeh/compare/v0.49.0...v0.50.0
[0.49.0]: https://github.com/0x3e4/tempeh/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/0x3e4/tempeh/compare/v0.47.1...v0.48.0
[0.47.1]: https://github.com/0x3e4/tempeh/compare/v0.47.0...v0.47.1
[0.47.0]: https://github.com/0x3e4/tempeh/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/0x3e4/tempeh/compare/v0.45.0...v0.46.0
[0.45.0]: https://github.com/0x3e4/tempeh/compare/v0.44.1...v0.45.0
[0.44.1]: https://github.com/0x3e4/tempeh/compare/v0.44.0...v0.44.1
[0.44.0]: https://github.com/0x3e4/tempeh/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/0x3e4/tempeh/compare/v0.42.0...v0.43.0
[0.42.0]: https://github.com/0x3e4/tempeh/compare/v0.41.0...v0.42.0
[0.41.0]: https://github.com/0x3e4/tempeh/compare/v0.40.0...v0.41.0
[0.40.0]: https://github.com/0x3e4/tempeh/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/0x3e4/tempeh/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/0x3e4/tempeh/compare/v0.37.0...v0.38.0
[0.37.0]: https://github.com/0x3e4/tempeh/compare/v0.36.1...v0.37.0
[0.36.1]: https://github.com/0x3e4/tempeh/compare/v0.36.0...v0.36.1
[0.36.0]: https://github.com/0x3e4/tempeh/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/0x3e4/tempeh/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/0x3e4/tempeh/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/0x3e4/tempeh/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/0x3e4/tempeh/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/0x3e4/tempeh/compare/v0.30.5...v0.31.0
[0.30.5]: https://github.com/0x3e4/tempeh/compare/v0.30.4...v0.30.5
[0.30.4]: https://github.com/0x3e4/tempeh/compare/v0.30.3...v0.30.4
[0.30.3]: https://github.com/0x3e4/tempeh/compare/v0.30.2...v0.30.3
[0.30.2]: https://github.com/0x3e4/tempeh/compare/v0.30.1...v0.30.2
[0.30.1]: https://github.com/0x3e4/tempeh/compare/v0.30.0...v0.30.1
[0.30.0]: https://github.com/0x3e4/tempeh/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/0x3e4/tempeh/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/0x3e4/tempeh/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/0x3e4/tempeh/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/0x3e4/tempeh/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/0x3e4/tempeh/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/0x3e4/tempeh/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/0x3e4/tempeh/compare/v0.22.1...v0.23.0
[0.22.1]: https://github.com/0x3e4/tempeh/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/0x3e4/tempeh/compare/v0.21.3...v0.22.0
[0.21.3]: https://github.com/0x3e4/tempeh/compare/v0.21.2...v0.21.3
[0.21.2]: https://github.com/0x3e4/tempeh/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/0x3e4/tempeh/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/0x3e4/tempeh/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/0x3e4/tempeh/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/0x3e4/tempeh/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/0x3e4/tempeh/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/0x3e4/tempeh/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/0x3e4/tempeh/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/0x3e4/tempeh/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/0x3e4/tempeh/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/0x3e4/tempeh/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/0x3e4/tempeh/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/0x3e4/tempeh/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/0x3e4/tempeh/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/0x3e4/tempeh/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/0x3e4/tempeh/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/0x3e4/tempeh/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/0x3e4/tempeh/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/0x3e4/tempeh/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/0x3e4/tempeh/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/0x3e4/tempeh/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/0x3e4/tempeh/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/0x3e4/tempeh/releases/tag/v0.1.0
