# How a decision is made

```mermaid
flowchart LR
    Client([client]) -->|TLS / HTTP| Who
    subgraph T [tempeh]
        direction TB
        Who["JA4 capture → identity & classification → counters"]
        Decide["bans → policies (CEL) + Sigma → score → action"]
        After["response-phase rules → reputation → event log"]
        Who --> Decide --> After
    end
    Decide -->|allow · tarpit| Proxy[nginx] --> Services[(your services)]
    Ctl["tempeh ctl"] -->|admin API :9000| T
    After --> Log[("events.jsonl<br/>SIEM · simulate")]
```

Every request goes through the same six steps.

**1. Identity.** tempeh resolves the client IP. `X-Forwarded-For` is only
honoured from `trusted_proxies`, walking the header from the right. tempeh
parses the TLS ClientHello (JA4, ALPN, GREASE, SNI) and classifies the
User-Agent as one of:

`browser`, `search_engine`, `ai_crawler`, `ai_assistant`, `ai_agent`, `seo`,
`monitoring`, `scanner`, `tool`, `unknown`

Bot claims are checked against the operators' published address lists, with
forward-confirmed reverse DNS, and Web Bot Auth signatures
(`client.bot_verified`; see [AI bots and agents](ai-bots-and-agents.md#ai-bots-and-agents)).
Naming a crawler does not exempt a browser-style User-Agent from the
consistency checks unless the claim was verified. A tool or scanner token
always outranks a crawler name.

**2. Behaviour.** Per-client counters cover the last minute: requests,
4xx/5xx, 404s, distinct paths, plus a *penalty* (reputation) with a
half-life. IPv6 clients are tracked per /64. Memory is bounded
(`state.max_clients`).

**3. Bans.** These are explicit bans by IP, CIDR, JA4 or swarm, with an
optional expiry time. A banned client is blocked before any rule runs.

**4. Rules.** Every policy and Sigma rule is evaluated. Each one has an
action:

| Action | What happens |
| --- | --- |
| `allow` | trusted. It wins over everything else, and overrules the other rules that matched (below). |
| `block` | 403 |
| `tarpit` | the request is held for `tarpit.delay`, then forwarded (or blocked with `tarpit.then: block`) |
| `challenge` | a browser has to solve a proof of work first; a client that solved one recently passes. See [Challenges](challenges.md#challenges). |
| `labyrinth` | a crawler gets generated pages instead of the upstream's. An explicit block wins over it; it wins over a block by score. See [Labyrinth](ai-bots-and-agents.md#labyrinth). |
| `score` | adds points (the default) |

The total score plus the client's reputation is compared with
`thresholds.challenge` (off by default), `thresholds.tarpit` (50) and
`thresholds.block` (80). Admins change them on the dashboard under *Rules*,
with a preview of what the last day would have looked like ([The score
thresholds](changing-things-from-the-dashboard.md#the-score-thresholds)).

**Hosts of their own.** A host can have thresholds of its own: strict for a
shop, lax for an API its partners call all day.

```yaml
thresholds:
  tarpit: 50
  block: 80
  hosts:
    shop.example.com: {challenge: 30, block: 60}   # tarpit as above: 50
    "*.api.example.com": {block: 120}
```

The closest entry decides: an exact name before `*.domain`, a longer
domain before a shorter one. What an entry leaves out is as `thresholds` says.
Everything that goes by the thresholds goes by the host's: what a request
gets, what a rule in shadow would have done, how much of a client's
reputation counts (up to the host's block, whatever it earned elsewhere),
what a tarpit or challenge rule holds against it after the response, and
what counts as a good request when tempeh learns the host's traffic. A
request another site's page made builds reputation only to below the
lowest block of all hosts, as the reputation counts on every one of them
([more](#repeat-offenders)).

**An allow rule overrules.** When an enforced `allow` rule matched, the
other rules that matched did nothing: the decision shows them as
*overruled*, and they count nowhere. They add no score (in the shadow view
neither), no hit to the rule, no count to a `rate` or a Sigma correlation,
nothing to the client's reputation after the response, no attack and no
report. A Sigma rule that sees a break-in in every clone of your own git
server stays quiet there, and keeps watching everyone else. The dashboard,
`tempeh ctl why`, the search (`trusted:`, `overruled:`) and log shipping
name the allow rule that decided.

What tempeh checks besides the rules still applies: bans, the concurrency
cap, body limits, the checks of MCP endpoints, the labyrinth's links and
the session cookie check. Since a trusted request leaves nothing behind,
bind an allow rule to what a client cannot choose, such as its address or
a sign-in, not to a path alone: anyone can send that path. Where one rule
is wrong and the others right, an [exception](policies-cel.md#exceptions)
takes that rule's matches only, and they show as *excepted*.

**5. Response phase.** Rules that need the upstream status (e.g. "a webshell
URL answered 200") run after the response. They cannot stop that request,
but they add their score to the client's reputation, so its next requests
are judged more harshly. Each blocked request also adds
`state.block_penalty`, except a Googlebot refused [for its address
alone](ai-bots-and-agents.md#a-false-googlebot).

**6. Event.** The request, the client state, the decision and every matched
rule are recorded in memory (for the API) and in `events.jsonl`.
`Authorization`-type headers are redacted, and only cookie names are kept.

Shadow-mode rules are evaluated and recorded (`shadow_action`) but never
change what happens. To see what they would have done, run
`tempeh ctl events -action shadow`.

## Repeat offenders

A client whose reputation reaches `state.offender_bans.penalty` is banned,
for longer every time it comes back to it:

```yaml
state:
  offender_bans:
    penalty: 300      # the reputation that bans; 0: off
    first: 10m        # the first ban
    max: 24h          # twice as long each time, up to this (at most 30 days)
    forget: 168h      # clear of trouble this long after its last ban: it starts over
    max_active: 5000  # repeat offenders banned at once, on every worker together
    per_minute: 60    # new bans a worker makes a minute
```

**Twice as long each time.** The first ban lasts `first`, the next twice
that, then four times, up to `max`: 10 min, 20 min, 40 min, … 24 h.

A ban earns no penalty, and the reputation fades while it lasts, so the next
ban comes only when the client misbehaves again after this one. A client
that keeps clear of trouble for `forget` after its last ban ends starts over
at `first`.

**An ordinary ban.** It is the address (an IPv6 client's /64), with a reason
such as `repeat offender: ban 3 in a row, reputation 312 >= 300`. It shows
under *Bans* and in `tempeh ctl bans`, is refused before any rule runs, and
expires on its own.

It holds in tempeh, so behind a CDN too, and reaches the kernel through
`kernel.include_bans` for clients that connect directly. The trace of the
request that earned it says so (`state.offender_ban`), the audit log has it,
and an Apprise `escalation` alert goes out.

**Lifting it** on the dashboard or with `ctl unban`, or forgiving the client
(`ctl forgive`), lets it start over: its count and its reputation are
cleared, or its next request would ban it again, for longer. Forgiving
leaves bans an operator made.

**Never banned:** private ranges (`kernel.never_escalate`, where load
balancers live), `trusted_proxies` and verified crawlers, as for the kernel.

**Not from another site's page.** A page anywhere can make its visitors'
browsers ask for blocked URLs of your site: an image, a frame, a form, a
fetch. Each is refused, but a browser's request another site made
(`Sec-Fetch-Site: cross-site` or `same-site`, from a client that looks
like a browser) builds reputation only to just below the block
threshold: never a ban, a kernel drop, or a penalty for its network or
swarm. Below the lowest block any host has (`thresholds.hosts`), and
below `state.offender_bans.penalty` and `kernel.escalate_penalty` where
those are lower, so the visitor's own next request is blocked, banned or
dropped on no host. Otherwise a dozen `<img>` tags would ban each visitor and
everyone behind the visitor's address. A scanner that sends these headers
is still refused by every rule it meets; it only builds no reputation
(above the block threshold) and earns no ban.

Such requests also count apart from the client's own: `client.rate_1m`,
`not_found_1m`, `distinct_paths_1m` and the others leave them out when the
client's own requests are judged, and hold everything when a cross-site
one is. A page that fires requests in the background (more than `flood`
allows) gets those refused, while its visitor's own page views go on; a
`Retry-After` such a request gets makes only cross-site requests early.

**Not for its own reputation.** A request blocked only because of what
the client earned before (no rule refused it, its own score is below the
block threshold) earns nothing more: the client's ordinary requests do
not keep its reputation up while it fades.

**Kept** in `offenders.json` next to `state.bans_file`, or in Redis with
several workers; read at startup.

> [!WARNING]
> Behind a carrier's NAT (CGNAT) or an office gateway many people share one
> address, and a ban holds for all of them. That is why `max` is a day, not
> a week; raise it where addresses are people's own.

<details>
<summary>Bounded: limits on the number of bans</summary>

An attacker with many addresses (an IPv6 /48 holds 65,536 /64s) must not be
able to make bans without end: every new ban rewrites `bans.json`, or reads
the bans from Redis, whole.

Past `max_active` bans in effect, or `per_minute` new ones on a worker, a
client that reaches the penalty is not banned. Its reputation goes on
blocking it while it lasts; what it loses is only the longer ban next time.
tempeh says so in its log at most once a minute and counts it in
`tempeh_offender_bans_skipped_total`.

Bans altogether, an operator's included, stop at 50,000 (`POST /v1/bans`
answers 409): ban a range in place of its addresses. Looking a request up
costs the same however many there are, and expired bans leave the file
within half a minute.

</details>

---

