# Attacks

The *attacks* page gathers what tempeh refused, and what got past that a
rule saw, into attacks. Each attack is one actor, of one kind, on one host,
from its first request until it falls quiet for half an hour. Rather than a
thousand lines in the decisions, you see one card: who, what, how it went,
and whether anything got through.

## What an attack is

The actor is the first of these a request has:

| Actor | |
| --- | --- |
| an agent run | the step numbers an AI agent attack framework writes into its requests (below) |
| a swarm | clients that look alike ([Swarms](swarms.md#swarms)) |
| a TLS fingerprint | one JA4 with one User-Agent family: one tool |
| a network | one AS, where there is no JA4 (behind a CDN) |
| a client | one address |

**Agent runs.** ARTEX and its forks number every step of an attack and
write the number into what they send (`artex-verify-i8920` as a
User-Agent, `pentest-i804759` as a name; see
[Agentic attack frameworks](ai-bots-and-agents.md#agentic-attack-frameworks)).
One installation counts on and on, whatever address it sends from, so a
request that carries such a number joins the run of the same framework
whose numbers are close to it (20,000 apart at most) and that sent within
the last two hours, from however many addresses: a residential proxy pool
that gives every request another one no longer scatters it. Its card says
the steps it took, `intent_family:` and `intent_step:` find its decisions,
and it comes before the attacks of single clients. Two installations whose
numbers happen to lie close look like one run.

The kind comes from the rules a request matched, the strongest first:

| Kind | From |
| --- | --- |
| break-in attempt (`exploit`) | rules tagged `exploit`, Sigma rules, body and MCP limits |
| logins tried (`credentials`) | rules tagged `credentials`, login attempts |
| probing (`recon`) | rules tagged `recon`: secrets, scanners, WordPress |
| proxy attempts (`relay`) | requests that asked tempeh to pass them on to another site ([Proxy requests](behind-your-reverse-proxy.md#which-names-tempeh-serves)); one attack an actor, whichever sites, listed where the paths are |
| scraping | rules tagged `scraping`, the labyrinth, the bot rules |
| flood | rules tagged `flood`, the concurrency cap |
| scripts and bots (`automation`) | everything else: fingerprints, reputation |

The shipped rules carry these tags. Give your own rules one in `tags`
(`tags: [exploit]`), or an ATT&CK tag on a Sigma rule
(`attack.initial-access`, `attack.reconnaissance`, `attack.credential-access`).
A ban or the concurrency cap joins the actor's attack already under way.

## What got past

A request tempeh let through is part of an attack when a rule in shadow
would have stopped it, a rule matched the site's answer, or a rule saw a
break-in or a login in it but had too few points to stop it, and the site
answered with content (2xx). Of the break-in, login and probing kinds,
these *got past*: the card says so first, with why.

A rule on a refused answer makes an attack too, where nothing got past: a
probe for an AI service the site answered 404 (`ai-service-probe`), a
login to an admin area answered 401. It is one of its rule's kind, and
what it looked for is its paths.

Some things do not count as getting past. A scraper or a script that only
a rule in shadow wanted to stop was let through, not past. A redirect is
no content. A rule on an answer the site refused (401 after a wrong
password) found nothing that got through. And what one of your own
`allow` rules let through (your git server, a webhook another rule takes
for an attack) is part of no attack at all.

Nor is what stops every visitor: a place in the
[waiting room](waiting-room.md), or the challenge while
[everyone is challenged](changing-things-from-the-dashboard.md#bypass-and-under-attack). A visitor there is part of an
attack only when a rule in shadow would have stopped them, too.

## What is new

An attack is marked *new* for:

- a path no attack used in the last month and that the host's visitors do
  not use (see [Anomalies](anomalies.md#what-it-learns));
- a TLS fingerprint the host's visitors never had;
- a rule's first hit in any attack.

Nothing is new in the first day tempeh watches. One attack that sends a
thousand paths fills its own list, not what counts as seen.

## The page

The attacks under way come first, in the order they matter: what got
past, then what is new, then the stronger kinds, the more clients and the
more requests. The tabs above narrow them to one kind, and the host picker
to one host.

| On a card | |
| --- | --- |
| the sentence | who did what where: *312 clients with one TLS fingerprint probed shop.example.com for what is there* |
| how it went | how many requests, how many stopped, challenged, let through |
| who and where | the paths, countries, networks and clients, three each |
| the bars | its requests over time, stopped, challenged and let through; the pointer reads each bar |
| *show its decisions* | the decisions of the actor on the host |
| *ban …* | for an hour: a swarm on its host, one client, or a TLS fingerprint on every host, offered only for one no host's visitors had (judged by the fingerprint, never by the User-Agent a client claims: a headless Chrome has Chrome's). A network is not banned |
| *more* | every list, each entry a search; the newest decisions; what the same actor did on the host before or after (probing, then a break-in); its rules in shadow with what each would have done enforced ([When a rule in shadow is ready](running-it-for-real.md#when-a-rule-in-shadow-is-ready)) and *enforce*; rules that would stop its requests and no good one in memory, to test or add in shadow ([Anomalies](anomalies.md#anomalies)) |

An attack small enough to be noise (fewer than 20 requests from one or two
clients, nothing new, nothing past) is not shown, and not kept once it
ends. Ended attacks stay a week, under *The last week*.

## Kept and shared

Every worker gathers every worker's decisions, so each shows the same
attacks. They are kept every hour and as tempeh stops, in a file next to
the stats (`attacks.json.gz`) and in Redis (`attacks`), and a restart
replays what came after. An attack's id is the same on every worker. The
clients are counted by a keyed hash, exactly up to 500 an attack and
estimated past that; the hashes go with the attack once it ends.

## From the API and the CLI

`GET /v1/attacks` lists them (`host`, `kind`, `all=1` for the small ones
too, `limit`), `GET /v1/attacks/{id}` gives one with every list; each
carries a `summary` in English for alerts and scripts. `tempeh ctl attacks` prints them, `tempeh ctl attacks <id>` one at length
with the rules suggested, and MCP clients have `tempeh_attacks`. See [Reporting and
Grafana](reporting-and-grafana.md#admin-api-reference).
