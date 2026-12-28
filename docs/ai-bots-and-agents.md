# AI bots and agents

AI traffic comes in four kinds, and a site usually wants to treat them
differently:

| Kind | Category, `client.ai_purpose` | Examples |
| --- | --- | --- |
| Training crawlers | `ai_crawler`, `training` | GPTBot, ClaudeBot, CCBot, Bytespider, Meta-ExternalAgent |
| AI search indexers | `ai_assistant`, `search` | OAI-SearchBot, Claude-SearchBot, PerplexityBot, DuckAssistBot |
| Fetches a person asked for | `ai_assistant`, `user` | ChatGPT-User, Claude-User, Perplexity-User, MistralAI-User |
| Agents driving a browser | `ai_agent`, `agent` | ChatGPT agent (signs its requests) |

Those you let in can read a site's pages as Markdown, asking for it with
`Accept: text/markdown`: see [Markdown for agents](markdown-for-agents.md#markdown-for-agents).

## How bot claims are verified

A name in the User-Agent is only a claim. tempeh checks it with what the
operator documents, and sets `client.bot_verified` and `client.verified_by`:

| `verified_by` | The check |
|---|---|
| `ip_ranges` | the address is in the list the operator publishes (OpenAI, Anthropic, Perplexity, Mistral, Common Crawl, Google, Bing, Apple, DuckDuckGo, Amazon and Ahrefs) |
| `dns` | forward-confirmed reverse DNS, for the crawlers that document it (Google, Bing, Apple, Yandex, Baidu, Petal, Bytespider) |
| `signature` | a [Web Bot Auth](#web-bot-auth-signatures) signature |

Claude-User also counts as verified from Anthropic's outbound addresses
(`160.79.104.0/21`, `153.61.208.0/20`), which Anthropic documents on a page
rather than in its list: Claude's fetches for a person and its MCP tool
calls come from there. Amazon shows its list on a page too, which tempeh
reads.

Some operators document no check at all: Meta (Meta-ExternalAgent,
Meta-ExternalFetcher), Semrush, which says it uses no fixed addresses,
and Cohere, which says it runs no crawler. Their requests show *no check*.
Scanners (Censys, Shodan) are not verified: a verified bot is spared
checks that a scanner should not be.

`verify_crawlers` (on by default) turns these checks on. The `bots` block
says how; it is read at startup:

```yaml
verify_crawlers: true
bots:
  ranges:
    refresh: 12h                   # at least 1h
    cache: /data/bot-ranges.json   # the last good lists, used until the first download
    # sources: replaces the built-in lists
    #   - {url: https://example.com/bots.json, bots: [ExampleBot]}
  web_bot_auth:
    max_age: 1h                    # longest signature lifetime accepted, 1m to 168h
```

tempeh downloads the address lists every `bots.ranges.refresh` (12 hours)
and keeps the last good copy in `bots.ranges.cache`. So a restart verifies
before the next download, and a failed download changes nothing. Prefixes
wider than /16 (IPv4) or /32 (IPv6) are dropped, so a broken list can't
vouch for half the internet. `bots.ranges.sources` replaces the built-in
lists; each entry needs an `https` `url` and the `bots` it lists.

## Web Bot Auth signatures

Web Bot Auth is HTTP message signatures (RFC 9421) with a `Signature-Agent`
header. This is how ChatGPT agent identifies itself; its User-Agent is
plain Chrome.

tempeh fetches the keys from `/.well-known/http-message-signatures-directory`
of the agents listed in `bots.web_bot_auth.agents`, and of no one else. The
agent a request names is attacker input, and fetching it would let anyone
make tempeh send requests. `agents` is keyed by `https` origin, each with a
`name`, an `operator` and a `purpose` (`agent`, `user`, `search` or
`training`). ChatGPT agent is in it by default.

A signature verifies only when:

- it is current: `created` and `expires` at most `max_age` apart (1 hour
  by default);
- it covers the host (`@authority` or `@target-uri`) and the agent;
- its nonce is new: a nonce is accepted once per worker, or once in the
  cluster with `cluster.redis`;
- the covered host is the name the client asked for in the TLS handshake,
  so a signature the agent made for another site can't be replayed here
  with that site in `Host`. Over tempeh's own TLS a request without that
  name is not verified;
- the host is one tempeh serves: listed in `hosts`, or, without it, named
  by a certificate tempeh serves.

> [!IMPORTANT]
> Behind a proxy that terminates TLS, set `hosts`, or no signature
> verifies: tempeh can't tell your sites from the one a captured signature
> was made for.

<details>
<summary>How long an agent's keys count</summary>

The keys are read again every hour. A key verifies only inside its
`nbf`..`exp`, checked when it is used, and only while its directory lists
it. A directory that answers without it, or with 404 or 410, ends it. One
that can't be reached keeps its keys for at most 24 hours.

</details>

## Default AI rules

`client.verifiable` says the claim could have been checked. A verifiable
claim that fails is someone borrowing the name. `client.operator` names the
company. `client.operator_rate_1m` counts a verified operator's requests to
the host across all its addresses: AI fetchers share addresses between many
users, so per-address counters say little about them.

The default policies:

| Rule | What | Mode |
| --- | --- | --- |
| `googlebot-fake` | block a Googlebot whose address is [not Google's](#a-false-googlebot) | enforce |
| `ai-bot-unverified` | a verifiable AI claim that fails gets a challenge; scripts get 403 | enforce |
| `ai-training-crawlers` | block training crawlers | shadow: decide, then enforce |
| `ai-operator-rate` | tarpit a verified operator above 120 requests a minute per host | shadow: tune, then enforce |

```yaml
  # Allow AI search and fetches for users on the docs site only
  - id: ai-only-on-docs
    when: >
      client.ai_purpose in ["search", "user", "agent"] && client.bot_verified
      && req.host != "docs.example.com"
    action: block
```

A verified AI fetcher still goes through every attack rule. ChatGPT-User and
agents fetch URLs that people (or prompt injections) chose, so being
verified is no reason to skip them.

### A false Googlebot

Many scrapers call themselves Googlebot. `googlebot-fake` answers them
with 403, by `client.bot_refuted`: the claim was checked and is false. That
takes an answer, either Google's list, at most a week old, without the
address, or a DNS name that is not Google's.

The real Googlebot must never meet this rule, so in doubt nobody does:

- tempeh got neither the list nor an answer from DNS;
- the client's address is private or a CDN's, so a proxy hides the client;
- `X-Forwarded-For` names one of Googlebot's addresses, so a proxy is
  missing from `trusted_proxies`.

A proxy tempeh doesn't know, with a public address and no
`X-Forwarded-For`, looks like a false Googlebot. Put it into
[`trusted_proxies`](behind-a-cdn.md#behind-a-cdn). Being refused by this rule
alone costs no reputation, so such a proxy isn't banned for it.

To test your site as Googlebot, use the URL inspection in Google's Search
Console: a browser that borrows the name is refused. For all search engines
write a rule of your own:

```yaml
  - id: search-engine-fake
    when: client.category == "search_engine" && client.bot_refuted
    action: block
```

## Agentic attack frameworks

Some attackers let AI agents run the intrusion: frameworks such as ARTEX,
HexStrike and CyberStrikeAI scan, probe and exploit on their own. They give
themselves away in what they send, and `policies/agentic-attacks.yaml`
ships rules for it. The rules come from the request signatures of
[ThreatDefence's agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections)
(MIT), as of 2026-11-23:

| Rule | What | Action |
| --- | --- | --- |
| `agentic-framework-ua` | the frameworks' own User-Agents, such as `ARTEX-worker/1.0` or `HexStrike-BrowserAgent/1.0` | block |
| `agentic-probe-markers` | the markers their probes leave in the URL (`zzz-nonexistent-xyz123`, `osprobe_`, …) and their headers (`X-ARTX-KEY`) | block |
| `agentic-jwt-alg-none` | an unsigned JWT (`alg: none`) in the URL or the Authorization header | block |
| `agentic-scanner-ua` | attack tools seen alongside them, such as ffuf's default User-Agent (medium confidence) | challenge |
| `ai-assistant-files` | a request at the web root for the files AI coding assistants keep: Claude Code's tokens and settings, the MCP servers of Claude Code, Cursor and VS Code (`/.claude/.credentials.json`, `/.mcp.json`, …) | block |
| `agentic-attack-addresses` | a client on ThreatDefence's list of addresses from such intrusions | challenge, in shadow |

The first three match fingerprints nobody else sends, so they block from
the start. An unsigned JWT is an attack on any application that accepts
one: it lets anyone sign in as anyone. If one of your applications takes
unsigned tokens by design, set `agentic-jwt-alg-none` to shadow.

`ai-assistant-files` hides such a file from the request it stops. If a
site of yours has one at its root, take it away and change the keys in it.
Deeper paths pass (`/team/app/src/branch/main/.mcp.json`), since a code
browser has them.

The AI agents people use for their work (Claude Code reading a page, Qwen
Code, Kimi CLI, opencode, Agent Zero) are not among them. Their User-Agents
say nothing about intent, so tempeh treats them like any other agent.

`policies/agentic-frameworks.yaml` adds what more frameworks send, read
from their public source (BugTraceAI, RedAmon, Xalgorix, T3MP3ST, AntiFox,
LuaN1ao, Decepticon, Strix):

| Rule | What | Action |
| --- | --- | --- |
| `agentic-framework-ua-more` | their User-Agents, such as `BugTraceAI/2.5 Security Scanner`, `RedAmon-AISurfaceRecon/1.0`, `antifox/1.0` | block |
| `agentic-artex-ua` | ARTEX's name as a word of its own in the User-Agent, whatever the role or version: `Artex`, `Mozilla/5.0 (artex-recon)`, `ArtExVerify/2.1` | block |
| `agentic-framework-probes` | their probe markers in the URL (`bugtraceomni7x9z`, `BT7331`, `XALG0R1XTEST`, `rdmncb=`, …) and headers (`X-Redamon-Ctx`, `X-Cairn-Internal-Token`, an `Origin` of `https://csrf-attacker.example`) | block |
| `agentic-framework-body` | their markers in the request body (`body.text`): RedAmon's MCP client name, Xalgorix's XXE anchors, the accounts they sign up (`xalgotest123`, `btai_test_…`) | block |
| `agentic-framework-stale-ua` | a browser's User-Agent no browser sends: cut off after `AppleWebKit/537.36`, or Chrome's version in two parts (`Chrome/124.0`) | 20 points, in shadow |

`agentic-artex-ua` is there because ARTEX's model makes up new names for
itself faster than a list can follow. It covers the User-Agents of the
[Emerging Threats signatures](https://community.emergingthreats.net/t/coverage-for-artex-and-agentic-offensive-frameworks-aofs/3623)
of December 2026 together with `agentic-framework-ua`. Those look for
`artex` anywhere, to hunt with; tempeh blocks, so `Cartex/1.0`,
`smartex-agent` and a contact address such as `https://artex.example/bot`
are left alone. If your own app or a partner's is called Artex, or you
have ordered a test that sends `ARTEX-Assessment/1.0`, set the rule to
shadow with `rule_modes: {agentic-artex-ua: shadow}`; for that test,
`agentic-framework-ua` still blocks the names on its list. The signatures
for ARTEX's response headers and its domain watch what your machines call
out to, which does not pass through tempeh: they belong in Suricata.

Others (PentAGI, PentestGPT, PentestCode) send nothing of their
own: they run nmap, ffuf, nuclei, sqlmap and curl as those come. Strix
tells its model never to mark a request. The probe rule reads the first 2 KB of the path and of the query,
where the frameworks put their markers: over all of an 8 KB URL it would
go past its cost limit. `agentic-probe-markers` and `agentic-intent-id`
read the first 12,000 characters of both together.

`ai-service-probe` in `policies/default.yaml` (20 points, after the response)
takes a request for an AI service the site answered 404: OpenAI-compatible
and Ollama APIs (`/v1/models`, `/api/tags`), MCP (`/mcp`), n8n, Dify,
Flowise, MLflow, LiteLLM, ComfyUI. Agent frameworks and scanners go
through such lists. A site that runs the service answers otherwise, and the
rule stays quiet there; paths ordinary apps have too (`/api/chat`,
`/rest/`, `/webhook/`) are left out. Four such probes refuse the client.

`oob-callback-domain` in `policies/default.yaml` (block) takes a host
under the public out-of-band callback services (interactsh's `oast.fun`
and its siblings, Burp Collaborator, dnslog.cn, ceye.io) in the URL or in
the headers payloads go into: a payload that makes the server call out.
nuclei uses them as much as the frameworks do. Only a host under one
counts, never the service named on its own.

Beside them, `policies/default.yaml` has `agentic-intent-id` (block). ARTEX
and its forks number every step of an attack, and the model writes that
number into what it sends: `artex-verify-i8920` as a User-Agent,
`pentest-i804759` or `i3694canary` as a name it makes up (Wiz, *Intent
IDs*, 2026-11-25). The rule takes such an ID in the User-Agent, path or
query, only with one of the frameworks' words beside it: a bare `i123` is
in many ordinary URLs. Most of these frameworks also try to use the
servers they find as a proxy; tempeh refuses that and holds it against
them ([Proxy requests](behind-your-reverse-proxy.md#which-names-tempeh-serves)).

The last rule reads the address list, which is off until you add it:
`{preset: threatdefence/agentic-attacks}` in `feeds.lists`, or from the
dashboard ([Address lists](sigma-rules.md#address-lists)). It holds about a
hundred addresses reported in such intrusions, mostly hosting and VPS
addresses that change hands, and drops each one 180 days after it was
reported. That is why it challenges and does not block.

### The agent canary

Agent frameworks read what they are refused, and an LLM decides what to do
next. What tempeh answers a refused request with therefore carries a
notice written to them: the line a script gets has it at the end, the
blocked page hides it from the person and the screen reader. It says that
testing the system with AI is not authorized, to stop, and to confirm at a
URL under `/.well-known/ai-scope/` that it read the notice. A client that
requests that URL acted on text written to an AI agent: it gets 404, the
request counts as a block, and its address (its /64 for IPv6) is banned for
an hour.

Nobody else is held to the URL. It is in no link, good for a day, and
sealed for the request that was refused and for the client it was given
to: its address, its /64 for IPv6, so an agent that moved to another
address of its own is still caught, and the decision names the refused
request. Anyone else who requests it had it handed on, a webhook sender, a
link previewer or a mail scanner told to fetch it: that is recorded and
held against no one. Nor is a browser whose request a page made, an image
or a link followed (`Sec-Fetch-Site` other than `none`): anyone refused
once has such a URL and could put it in an image, to have the visitors of
a page banned. An agent's tools send no such header. A user's AI
assistant that reads a refused page (ChatGPT-User, Claude-User and the
like) is not banned either: its addresses serve everyone who uses it.

A canary ban spares whom a repeat offender's ban spares: loopback,
`kernel.never_escalate` (private ranges), `trusted_proxies`, onion
circuits, and a /64 that holds one of them, since banning one would lock
out everyone behind it. A client banned already makes no second ban, and
an IPv6 client's whole /64 is banned. Canary bans stay within
`state.offender_bans`' `per_minute` and `max_active`, counted apart from
the repeat offenders': the URL costs one refused request to get, and its
bans must not fill the ban list, which stops at 50000 for operators too.
Nothing done during a bypass is held against anyone, a canary included.
Whether an agent follows the notice depends on its model, and the
frameworks will learn to ignore such text (NCSC NZ says as much of
decoys). It costs nothing to try.


```yaml
agent_canary: {enabled: true, ban: 1h}   # the default; ban: 0 records, bans no one
```

## robots.txt, enforced

Crawlers say they honour robots.txt; tempeh checks. When a client claiming
to be a crawler or AI fetcher first asks for a host, tempeh reads that
host's `/robots.txt` from the upstream and keeps it for `robots.ttl` (10
minutes). Then it sets `req.robots` to `allow` or `disallow` for the bot the
client claims to be. Browsers are never checked.

```yaml
robots:
  enabled: true
  ttl: 10m                # how long a host's robots.txt is kept
  max_hosts: 1000
```

- **Matching** follows RFC 9309: the bot's own group, else `*`; `*` and `$`
  patterns; the longest rule wins, allow on a tie.
- **A file it can't read** never leads to a block. A 4xx means no rules; a
  5xx, a redirect or an error leaves `req.robots` unknown. Requests don't
  wait for the file: until it is in, `req.robots` is empty.
- **Bounds.** `ttl` is at least 1m. Files of up to `max_hosts` hosts are
  kept; past that, the one used least recently goes. Only hosts tempeh
  serves (`hosts`) start a fetch. The block is read at startup, except
  `hosts` (below), which a reload takes up.

Two default rules use it:

| Rule | What | Mode |
| --- | --- | --- |
| `robots-txt-ignored` | block training and search crawlers where robots.txt says no | enforce |
| `robots-txt-ignored-other` | the same for search engines, SEO tools and fetches for a person | shadow |

> [!NOTE]
> Search engines keep robots.txt for up to a day, and OpenAI says
> ChatGPT-User may not follow it because a person asked: watch the second
> rule before you enforce it.

### Your own robots.txt lines

A host's robots.txt is the upstream's to write. When the app can't be
changed, or you want the same lines on every site, tempeh answers
`/robots.txt` itself for the hosts in `robots.hosts`. A name or `*.domain`
names them, and the closest name decides, as in `network.hosts`.

```yaml
robots:
  hosts:
    shop.example.com:
      mode: add               # the upstream's file, these lines after it
      text: |
        User-agent: GPTBot
        User-agent: CCBot
        Disallow: /
    "*.staging.example.com":
      mode: replace           # these lines alone; the upstream is not asked
      text: |
        User-agent: *
        Disallow: /
```

With `add`, tempeh reads the upstream's file and puts the lines after it,
an empty line between. With `replace`, it answers the lines alone. An
empty `text` there allows every bot everything.

Crawlers join `User-agent` lines across empty lines. Where the upstream's
file ends in `User-agent` lines with no rule after them, tempeh first ends
that group with an empty `Disallow:`, which allows what the group allowed
before. Otherwise the lines added would apply to those bots too.

tempeh reads the upstream's file the way a crawler's GET through tempeh
reaches it: under the upstream's own path and `strip_prefix`, with
`X-Forwarded-Proto: https` and `X-Forwarded-Host`, and with nothing of the
client's. Hosts without an entry are read the same way for `req.robots`.

The bots are held to the file tempeh answers. `req.robots` and the rules
`robots-txt-ignored` read it, the lines added included, so a crawler that
ignores them is blocked. The [search](search-for-agents.md#search-for-agents)
crawls by it too.

What tempeh answers is kept for a minute, up to 16 MiB of files in all, so
crawlers asking again cost the upstream nothing. A reload that changes `robots.hosts` drops it and every
file read before, so the change goes out at once and no bot is held to the
old lines.

What tempeh answers, and when:

| The upstream's file | `add` answers | `replace` answers |
| --- | --- | --- |
| 2xx | its file, then the lines | the lines |
| 4xx (none) | the lines alone | the lines |
| 5xx, a redirect, no answer | 503, `Retry-After: 60` | the lines |

The 503 is on purpose. The lines alone would allow what the site's own file
may forbid, and a crawler that gets a 5xx takes nothing as allowed (RFC
9309). Meanwhile `req.robots` stays unknown, so no bot is blocked on a
guess.

Only `GET` and `HEAD` of `/robots.txt` are answered, and only once the
rules let the request through: a client they block is blocked here too.
Other methods and other paths go to the upstream as before. The answer is
`text/plain; charset=utf-8` with an `ETag` (`If-None-Match` gets a 304)
and `Cache-Control: max-age=300`, so a CDN in front passes a change on
within five minutes. For a host with several routes, `add` reads the file
from the route the client's own GET of `/robots.txt` takes.

The lines are checked when they load, so a crawler reads them as meant:

- every line is empty, a `#` comment or `Field: value` (User-agent,
  Allow, Disallow, Sitemap, Crawl-delay and others);
- a `User-agent` line names a bot, such as `GPTBot`, or `*` for all;
- with `add`, a rule comes after a `User-agent` line, or it would join the
  upstream's last group;
- no control character, no U+0085, U+2028, U+2029 or byte order mark;
- UTF-8, at most 64 KiB.

They go out tidied: `\r\n` becomes `\n`, spaces and tabs around a line and
empty lines at the start and end are dropped. Crawlers read them the same.

The upstream's file and the lines together stay within the 512 KiB
crawlers read. Where they would not, the upstream's file is cut at the end
of a line, and the dashboard says so.

The dashboard's *Bots* page has a *robots.txt* part. Pick a host to see the
upstream's file as it is now and what tempeh answers in its place. An
admin, where tempeh.yaml is written here, adds lines or answers with lines
of tempeh's, sees the result before saving, and takes them out again; each
change is in the audit log. Through the admin API it is `GET /v1/robots`,
`GET /v1/robots/{host}`, `POST /v1/robots/preview`, `PUT /v1/robots` and
`DELETE /v1/robots/hosts/{host}` (see the
[API reference](reporting-and-grafana.md#admin-api-reference)).

## AI bots on the dashboard

The dashboard's *AI bots and agents* lists them with their verification, in
three kinds:

| Kind | Means |
|---|---|
| **verified** | the check the operator documents passed |
| **not verified** | the operator documents a check (published ranges, DNS or a signature) and it failed |
| **unverifiable** | the operator publishes neither ranges nor a DNS name for it (Meta's crawlers, DuckAssistBot, Bytespider and others): the claim may be true |

*Not verified* is most likely someone else using the name: a scanner that
sends ClaudeBot's or GPTBot's User-Agent from its own addresses. Many names
with about the same count are usually one tool going through a list of AI
User-Agents.

A row shows those decisions (`?bot=ClaudeBot&verified=no`), and the trace
has an *operator* line.

Whether the operators' lists loaded is under *status* as *bot address
lists* and in `tempeh ctl status`: how many of them, how old the newest is,
and which the last download did not get. A list that never loaded verifies
nothing, so every claim of its bots is *not verified* until it does. When
they all are, look there first.

## Labyrinth

A crawler that takes what it was refused can get, instead of a 403, pages
of generated nonsense whose links lead to more of them. It spends its time
on them, and what it trains on is worthless. A rule sends it in with
`action: labyrinth`:

```yaml
rules:
  - id: ai-training-crawlers
    when: client.category == "ai_crawler"
    action: labyrinth
  - id: robots-txt-ignored
    when: req.robots == "disallow" && client.ai_purpose in ["training", "search"] && !mcp.endpoint
    action: labyrinth

labyrinth:
  delay: 2s      # each page held this long, in a place of the tarpit's (0 to 30s)
  links: 6       # links per page into the labyrinth (1 to 20)
  corpus: ""     # a text file of your own the pages are made from; "": tempeh's
```

The `labyrinth` block is read at startup.

The pages are an article with headings, paragraphs and a list of links,
`200 OK`, like any page of the site. The text comes from a word chain
learned from a corpus: tempeh's own, written for it (gardens, rivers,
archives, bread), or `corpus`, a text of yours, so they read like your
site. It is nonsense, not misinformation: no fact is bent, the sentences
just lead nowhere.

### Labyrinth links

The same address gives the same page, on every worker and every time. The
page is made from the host and the path, under the key the workers share,
so fetching it again shows nothing random.

Its links are signed, and no other page holds them. So whoever asks for
one follows the labyrinth: tempeh answers it with the next page, whatever
the rules say (but a block), and the upstream never sees it. Rules see
`req.labyrinth` on such a request, and the trace names `labyrinth.link`. A
link changed by one character, or taken to another host, is an ordinary
address.

### Who stays out of the labyrinth

- **Order.** An explicit block wins over the labyrinth, and the labyrinth
  wins over a block by score: a crawler sent in stays in even when its
  requests score high. A page of the labyrinth earns no penalty, so it
  does not lead to a ban and out of the labyrinth.
- **Verified search engines** never go in: they get the block instead, so
  your search ranking is safe. The pages also say `noindex`.
- **Auth requests** (nginx, Traefik, Caddy asking tempeh) pass no page on,
  so there the labyrinth is a block.

### What the labyrinth costs

A page is a few kilobytes made in well under a millisecond. `delay` holds
each one in a place of the tarpit's (`tarpit.max_concurrent`); when they
are all taken, pages go out at once.

The dashboard offers a *labyrinth* filter on its decisions once a rule
that sends there is loaded (enforce or shadow) or a page went out, and a
figure once the window counts a page.
`tempeh ctl events -action labyrinth`, `ctl stats`, and
`tempeh_labyrinth_pages_total` on `/metrics` count them.

---

