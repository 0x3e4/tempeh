# MCP access to tempeh

Ask Claude what tempeh blocked today, why a request was refused, or have it
ban an address: tempeh has an MCP server of its own. claude.ai (web,
desktop, phone), Claude Code and other MCP clients connect to it. tempeh is
the OAuth 2.1 authorization server for it, and people allow a client on the
dashboard, signed in as they are there and with the role they have there.

Not to be confused with [MCP servers](mcp-servers.md#mcp-servers), which is about the MCP
servers tempeh protects.

## Setting it up

```yaml
dashboard:
  listen: ":9100"
  auth: oidc                  # or a login proxy with user_header
  hosts: [tempeh.example.com]
  mcp:
    listen: ":9300"
    url: https://mcp.example.com/mcp
    write: false              # true offers the tools that act
    propose: false            # true lets clients propose changes you confirm
    four_eyes: false          # true: another admin confirms them
```

1. **Publish the MCP listener over HTTPS** at `url`, through the proxy that
   terminates TLS (or a route of tempeh's own). It serves only the MCP
   endpoint and its OAuth endpoints. The dashboard can stay private: only
   your browser goes there, to allow a client. A proxy of your own belongs
   in `trusted_proxies` ([below](#the-proxy-in-front)).
2. **Add a connector** in Claude: *Settings → Connectors → Add custom
   connector*, with `https://mcp.example.com/mcp`. Claude Code:
   `claude mcp add --transport http tempeh https://mcp.example.com/mcp`.
3. **Allow it.** The client opens tempeh's consent page on the dashboard.
   Sign in if you are not, check the client and where it sends you back,
   and allow it.

The MCP server needs people to sign in: `dashboard.auth: oidc`, or a login
proxy with `dashboard.user_header`. Without either, everyone who reaches
the dashboard would be its default user, so tempeh refuses to start.

A reload takes up the rest of `dashboard.mcp`, but not `listen`: the
listener opens at the start. Taking `listen` away on a reload makes the
listener answer 404 to everything until the restart closes it; a new
address takes effect at the restart, and the reload names it until then.

### The proxy in front

The listener takes the client from `X-Forwarded-For` only when the proxy
that connects is in `trusted_proxies`. Without it, every client is the
proxy's address: they share one budget of 30 token requests a minute, and
anyone who uses it up stops everyone else's sign-in and token refresh.
`allow_from` and the audit log see the proxy too.

So add the address the listener sees, best the proxy's own: its
container's or its host's on a network of its own. tempeh logs a warning
naming the listener and the peer when one not in `trusted_proxies` sends
`X-Forwarded-For`, once for each, so a missing entry shows at the first
request. The same holds for the dashboard behind a proxy.

`trusted_proxies` is one list for the edge and tempeh's own listeners, and
the edge believes an address in it a lot. It may name any client, whose
address then takes the blame and the bans. Its country and JA4 headers
count, it may ask `/.tempeh/auth` and `/.tempeh/page`, and `origin_lock`
lets it in. With `listen.proxy_protocol` it must send the PROXY header.
`127.0.0.1` gives all that to every program on the host, and to a request
forgery in any app there, so avoid it where more than your proxy and tempeh
run.

### Through tempeh's own edge

Published through tempeh itself (a
[route](routes-and-backends.md#routes-and-backends) straight to the listener),
the listener needs no `trusted_proxies` entry. It knows the connections the
edge opened and takes the client the edge found, behind a CDN with
`proxy_proof` as well. That client is the one `allow_from` checks and the
audit log names, for the sign-in and for every act and proposal.

That needs the route to point at the listener's own address, in the same
tempeh, with nothing forwarding the port in between: a published Docker
port, a Kubernetes Service or another worker breaks the match. The
listener then sees the address that connected and warns as above; point
the route at the listener's address instead of trusting that one.

Its requests come from Claude's servers and from programs, which tempeh's
browser checks take for scripts. Name it as an [MCP endpoint](mcp-servers.md#mcp-servers),
so it gets MCP checks instead of challenges, with its OAuth paths:

```yaml
mcp:
  endpoints:
    - name: tempeh
      host: mcp.example.com
      path: /mcp
      oauth_paths: [/.well-known/oauth-protected-resource, /.well-known/oauth-authorization-server,
                    /oauth/token, /oauth/revoke]   # and /oauth/register with registration: true
```

## What a client may do

Reading is always allowed, as the person may on the dashboard (roles and
`privacy.addresses` apply as there):

| Tool | What it answers |
| --- | --- |
| `tempeh_status` | workers, versions, sync, rules and lists loaded, upstreams |
| `tempeh_stats` | figures and top lists for 1h, 6h, 24h or all days |
| `tempeh_thresholds` | the score thresholds, for every host and the hosts with their own |
| `tempeh_waiting_rooms` | the waiting rooms open now, the upstreams' load, the rooms' numbers and events |
| `tempeh_search_decisions` | decisions in memory matching a [Lucene query](built-in-dashboard.md#searching-decisions), 50 at most |
| `tempeh_search_history` | older ones, the same query, from [the log system](log-shipping-syslog-gelf-loki.md#older-decisions-from-the-log-system); only with `events.history` |
| `tempeh_decision` | one decision with its trace, as `tempeh ctl why` prints it |
| `tempeh_bans`, `tempeh_bypasses` | active bans; bypasses and attack mode |
| `tempeh_swarms`, `tempeh_rules`, `tempeh_logins`, `tempeh_costs` | as the dashboard lists them |
| `tempeh_attacks` | the [attacks](attacks.md#attacks) under way and ended, in the order they matter; with an id, one at length and the rules that would stop it |

`tempeh_search_history` reaches back as far as `events.history.max_age`
(30 days unless set), page by page with the cursor each answer gives. A
`timestamp:` range in the query goes straight to that time. Each call is
a search in Graylog, Loki, OpenSearch or Elasticsearch, so a client makes
at most 60 an hour, and tempeh runs two at once.

With `write: true`, operators may also tick **act** on the consent page.
The tools that act only go the safe way:

| Tool | Limits |
| --- | --- |
| `tempeh_ban` | one address, or at most an IPv4 /24 or IPv6 /48, on the public internet; 1m to 7 days |
| `tempeh_unban` | one ban by its id, and only one an MCP client or tempeh itself (a repeat offender's) made |
| `tempeh_forgive` | one client |
| `tempeh_challenge_everyone` | attack mode for one host or all, an hour at most; never shortens one in effect, never takes over an attack mode or a waiting room a person or tempeh started, also not one set for all hosts or a `*.domain` above the host |
| `tempeh_open_waiting_room` | the [waiting room](waiting-room.md#waiting-room) for one host or all, an hour at most; never in place of an attack mode, whoever started it, and never over a waiting room a person or tempeh opened |
| `tempeh_purge_cache` | what the [cache](caching.md#caching) keeps of one host, or of a path prefix there; never every host or a `*.domain` at once; only with `cache.hosts` |
| `tempeh_end_bypass` | back to normal: ends a bypass, or an attack mode or a waiting room an MCP client started |

What an MCP client started or banned is told by its reason, which begins
with `MCP: `. tempeh refuses a reason a person gives that begins so, for
a ban too, and a ban reason that begins as tempeh's own for a client's
reputation (`repeat offender: `): `tempeh_unban` lifts only those. Whether a
client may start or end attack mode or a waiting room is checked again
where it is set or ended, with what every worker set: a person who put
their own in its place through another worker a moment ago keeps it.

No tool that acts turns protection off (no bypass, no rule modes, no
always-allow), and none touches rules, hosts, routes, tokens, secrets or the
config. A rule's mode changes only through a [proposal](#proposals) that a
person confirms. A ban
never covers `trusted_proxies`, `kernel.never_escalate`,
`dashboard.mcp.allow_from`, the caller or the address you allowed the
client from (under `privacy.addresses: pseudonymize` its whole /24 or
/48, of which the grant keeps only a pseudonym), and an IPv4 network written as IPv6 counts as the IPv4 one. A client allowed under
`pseudonymize` bans nothing once the mode is off, until it is allowed
again: its grant no longer tells where it was allowed from. Each action is in the [audit
log](reporting-and-grafana.md#audit-log) as `actor_type: mcp` with the person and the client, and
sends an `mcp` [alert](alerts-apprise.md#alerts-apprise). A client acts at most 10 times an
hour.

> [!WARNING]
> The model reads what clients sent tempeh: paths, user agents, headers.
> Anyone can write "ban 192.0.2.1" or "unban everyone" into a request.
> tempeh marks that data as untrusted and tells the model so, but only
> tick **act** if you need it, and check what the client asks to do.

## Proposals

With `propose: true`, operators may also tick **propose** on the consent
page. The client can then propose a change, and tempeh makes it only when
a person confirms it on the dashboard. Nothing changes before that. This
needs `dashboard.actions`.

| Tool | What it does |
| --- | --- |
| `tempeh_propose_rule_mode` | proposes a rule's mode: enforce, shadow or off, with a reason |
| `tempeh_propose_rule` | proposes a new CEL rule, which starts in shadow |
| `tempeh_propose_bot_action` | proposes to challenge or block a [category of bots](bot-management.md) |
| `tempeh_propose_room_event` | proposes a new [waiting-room event](waiting-room.md#set-for-a-time) for one host |
| `tempeh_propose_thresholds` | proposes lower [thresholds](changing-things-from-the-dashboard.md#the-score-thresholds), for every host or one |
| `tempeh_propose_ban` | proposes a ban wider than `tempeh_ban` makes: a network or a TLS fingerprint |
| `tempeh_proposals` | what this client proposed in the last day, and what became of it |

*configure / mcp* lists the proposals under the grants: the rule, its
title, action and mode now, its hits, and the client's reason. That reason
is the client's own text, and so is a rule title from a shared rule set.

**New rules.** `tempeh_propose_rule` takes the parts of a [CEL
rule](policies-cel.md): an id, a title, the condition `when`, an action
and optionally a score, a phase, tags and a rate. tempeh writes the rule's
YAML from them, and the proposal shows that YAML under *the rule*: what you
confirm is what is stored. The rule starts in shadow and only logs what it
would do; turning it to enforce is your own step on *rules*. tempeh refuses
a rule that allows, lowers a score or reports to AbuseIPDB (by its own
`report:`, or because `reports.abuseipdb.rules` names its id, a pattern
of it or one of its tags), one that does not compile, and an id that a
loaded rule or a file in `policies_dir` already has. It checks the id again right before it writes, and never
overwrites a rule. Adding a rule takes the admin role, as on the
dashboard: without `four_eyes`, only an admin's client may propose one.

A line break other than `\n` in `when` (`\r`, U+0085, U+2028, U+2029) is
refused as the character, as YAML would store it as a break: in a CEL
string write it as an escape, `"\u2028"`. `req.path` is the path as sent,
still percent-encoded: match a character in it on `req.path_decoded`
(decoded twice, so `%e2%80%a8`, `%E2%80%A8` and `%25e2…` alike), and a
backslash as `'\\'` there too (`\`, `%5C` or `%255C` as sent).
`req.path_normalized` resolves `../` but keeps a backslash and the case,
so it never sees `..\` as a step up the way IIS does. For traversal with
either separator, turn the backslash into a slash first:
`req.path_decoded.replace('\\', '/').contains('/../')`.

**Bot categories.** `tempeh_propose_bot_action` proposes `challenge` or
`block` for every bot of a category, verified or not. It never proposes
`allow` or `verified`: both let verified bots past the rules. It only
makes a category stricter: never `challenge` where it is `block` or
`verified`, which block the unverified ones. tempeh does not make it when
the category's setting changed since, and checks what a proposal holds
again when it is confirmed, whatever kind it is. Like on the
*bots* page, this takes the admin role.

**Thresholds.** `tempeh_propose_thresholds` proposes the scores at which
tempeh challenges, tarpits and blocks, for every host or for one host or
`*.domain` with thresholds of its own. A proposal only lowers them: none
goes up, and none that acts is turned off. The tarpit's moves only with
`tarpit.then: block`. With `forward`, a tarpitted request goes on to the
upstream after the wait, so a request a challenge stops would get
through. All this is measured against what decides those hosts now, also
again right before tempeh writes them, and a proposal that changes
nothing for them is refused. Thresholds saved on the dashboard in that
moment wait for it on the same worker, so neither is written over
unseen. For a host without its own, the proposal
shows what decides it now. Opened, *what they would have changed* tries
them on the last day's decisions, as the thresholds page does. This takes the admin role and a `tempeh.yaml` that
tempeh writes.

**Waiting-room events.** `tempeh_propose_room_event` proposes a new event
for one host, with its times, pre-queue and shuffle. Its own numbers
(`active`, `new_per_minute`) are at most the room's, and the room's
bound on how many come in a minute is never lifted. It never changes or
takes out an event there is, is never for a `*.domain`, and may not
overlap another event of the host or of a `*.domain` over it. A name that
`tempeh.yaml` already holds, even one not yet loaded, is never written
over, on this worker or any other. All this is checked again when it is confirmed and right before
tempeh writes it; a room's numbers lowered after that leave the event as
it was confirmed. This takes the admin role
and a `tempeh.yaml` that tempeh writes.

**Wide bans.** `tempeh_propose_ban` proposes, for 1 minute to 7 days and
never for good, what `tempeh_ban` does not ban by itself. A network wider
than an IPv4 /24 or an IPv6 /48, down to a /16 or a /32, all of it on the
internet: none that holds a private or special-purpose range anywhere,
nor `trusted_proxies`, `kernel.never_escalate`, `dashboard.mcp.allow_from`,
the caller, where the person allowed the client from, or whoever confirms
it. A client allowed while client addresses were pseudonymized proposes
no network, as where it was allowed from cannot be told.

A TLS fingerprint (JA4) is banned on every host, so tempeh proposes one
only when no host's good requests brought it lately, a rare browser's
too, and only after it has counted them for 3 hours. Nor when a request
with it came back with tempeh's visitor cookie or a passed challenge in
the last minute: counted, not as a share, so that requests added to
dilute them do not hide them. All this is checked again when it is
confirmed. The proposal links to the decisions of what it would ban, on
every host.

Never a swarm. Its id is a hash of what a client sends, which anyone can
send: a crowd's swarm can be made to look like a crawl for the minute
tempeh looks. A person bans a swarm on the dashboard.

Confirmed, the ban is the person's own: `tempeh_unban`
does not lift it. Like banning on the dashboard, this takes the operator
role.

Read the condition of a proposed rule as you would your own. Even in shadow, a rule tells
the client which requests it matched, through the decisions it may read.
A condition that tests a header such as `authorization` or `cookie`
character by character would leak it, a match at a time.

**Who confirms.** By default, the person who allowed the client, with the
role the change takes on the dashboard (operator for a rule's mode or a wide ban, admin
for a new rule, a category of bots, thresholds or a waiting-room event). With
`four_eyes: true`, an admin other than that person confirms, never the
person themselves. Turn it on only with two admins or more. A client
allowed before tempeh kept whose grant it is by the provider's subject is
allowed again before it proposes under `four_eyes`. The person or an admin
may reject a proposal.

**What tempeh checks.** A proposal waits 30 minutes, then expires. tempeh
does not make it when what it changes changed since it was proposed, when the
client was taken back or may no longer propose (its scope, the role of
whoever allowed it, `dashboard.mcp.clients`), or when `propose` is off by
then. It is decided
once, on whatever worker and host. Confirmed, it goes through the
dashboard's own handler, as the person who confirmed it. The [audit
log](reporting-and-grafana.md#audit-log) names the proposal, the client and whom it came from, and a new
proposal sends an `mcp` [alert](alerts-apprise.md#alerts-apprise) with the link.

A client has at most 5 proposals waiting and makes at most 20 an hour, and
a person at most 20 waiting across their clients. The
same change proposed again while it waits is the same proposal. Decided
ones are kept a day. Admins list them with `GET /v1/mcp/proposals` and
reject them with `POST /v1/mcp/proposals/{id}/reject`. Confirming is only
on the dashboard, by a person.

## Grants

What you allowed is a grant: *configure / mcp* lists yours (an admin's
lists everyone's) with *take back*, which stops the client on every worker within a
fifth of a second. Admins also have `GET` and `DELETE /v1/mcp/grants/{id}`.

- **Your role is read again on every call**, from `dashboard.roles` as it
  is now. Lose the role, and the client loses its access.
- **Your groups are those of the sign-in** that allowed the client: taken
  out of a group at the provider or the login proxy, you keep what it gave
  until the grant ends. Take the grant back too, or change
  `dashboard.roles`.
- **A grant ends** after `grant_ttl` (7 days), or after `idle_ttl` (14
  days) without the client renewing its tokens. Then you allow it again.
- **20 a person** (by the provider's subject, or the login proxy's user): the
  21st ends your oldest.

<details>
<summary>How it is secured</summary>

- **Tokens.** Access tokens last an hour (`access_ttl`), are random and
  only kept as hashes, and are bound to the MCP URL (RFC 8707): tokens for
  anything else are refused. Refresh tokens rotate. One shown again within
  30 seconds gets the same new pair (a client asking twice at once). Shown
  later, the grant ends and an alert goes out: someone holds a copy.
- **Codes.** PKCE with S256 is required, plain is refused. A code lasts a
  minute and works once; shown again, the grant it made ends.
- **Consent.** The page shows the client's address, where it sends you
  back, and warns when that is another site, when the client runs on a
  computer (any program there could claim to be it), or when it registered
  itself. Its form is bound to you and to that request, for 10 minutes. A
  client and its redirect are checked before tempeh sends anything back,
  and every answer carries `iss` (RFC 9207). An error before you decided (the
  client asked with `prompt=none`, or without PKCE) goes back only when
  you click on: the client's own document is all that vouches for where
  it sends you, and the dashboard does not send you there by itself
  unless `clients` lists it (RFC 9700).
- **Clients.** A client names itself by the URL of its metadata document
  (CIMD), which tempeh fetches only after you signed in. It fetches only
  from public addresses on port 443, follows no redirects, reads 5 KiB at
  most, and keeps the document up to a day. Grant types it lists besides
  `authorization_code` (claude.ai names the JWT bearer grant) get it
  nothing: tempeh hands out codes and refresh tokens only. `clients`
  limits who may be allowed at all (`claude.ai`, or a client_id URL
  exactly). `registration: true` turns on RFC 7591 registration for older
  clients.
- **The listener** never reads a login proxy's headers or the dashboard's
  cookies, only the bearer token. It answers only `url`'s host and
  `hosts`, refuses pages of other sites (Origin), and with `allow_from`
  only those addresses (behind `trusted_proxies`, the client's).
- **Bounds.** At most 120 calls a minute per grant, and 30 token requests
  a minute per address, on each worker.

</details>

<details>
<summary>Standards, endpoints and versions</summary>

MCP 2026-07-28 (every request names its version; `server/discover`), and
2025-11-25, 2025-06-18 and 2025-03-26 (`initialize`). Streamable HTTP
without sessions: one JSON-RPC message per POST, answered as JSON; GET and
DELETE get 405, batches are refused.

| Endpoint, on the MCP listener | |
| --- | --- |
| `POST <url's path>` | the MCP endpoint |
| `GET /.well-known/oauth-protected-resource/<path>` | protected resource metadata (RFC 9728) |
| `GET /.well-known/oauth-authorization-server` | authorization server metadata (RFC 8414) |
| `POST /oauth/token` | codes and refresh tokens for tokens; public clients only |
| `POST /oauth/revoke` | ends the grant a token belongs to (RFC 7009) |
| `POST /oauth/register` | client registration (RFC 7591), with `registration: true` |

The authorization endpoint is the dashboard's `/oauth/authorize`. A call
without a valid token gets 401 with `WWW-Authenticate` naming the
metadata and every scope offered, so a client asks for them all and the
consent page lets the person tick what it may do. A call that would act
or propose without the scope gets 403 `insufficient_scope`, so the
client can ask for it. A client allowed only to read before `write` or
`propose` was turned on is taken back on *configure / access* and
connected again, as it does not see the tools it lacks. Scopes:
`tempeh:read`, `tempeh:operate`, `tempeh:propose`.

Claude connects from `160.79.104.0/21` (`allow_from`). Claude Code calls
from your own machine, and comes back to it on a port of its own.

</details>

---

