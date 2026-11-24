# Anomalies

Rules catch what they describe. A flood from a network nobody wrote a rule
for, a wave of errors on one route, or a site whose visitors stopped coming
is a change against what is normal for that site. tempeh learns what is
normal, and says when traffic leaves it for minutes on end.

It needs no configuration and no outside service, and it decides nothing:
an anomaly is shown under *monitor → anomalies* and sent as an alert, and
you decide what to do.

## What it learns

For every host, and for each of a host's routes (`/orders/:id`, as
[costs](costs.md#costs) group paths), tempeh counts each minute:

| Metric | What it counts |
| --- | --- |
| requests | every request |
| client errors, server errors | answers 400 to 499, 500 and up, of what tempeh let through: its own challenge and block pages are not the site's |
| blocked | requests tempeh did not let through |
| clients | different clients |
| new countries, networks, JA4, User-Agents | requests with a value the host's good traffic never brought (whole hosts only) |

The normal is per hour of the day: Monday 3 am and Monday 3 pm differ more
than two Mondays do. Each hour's normal is a weighted mean over about two
weeks, with how much it varies. tempeh speaks for an hour once it has
learned a week of it, so a new install is quiet for its first week. The
page says how far it got.

It learns only from good traffic: requests tempeh allowed, that no rule,
shadow ones included, wanted more for, from clients it did not ban, with a
low score (under half the lowest threshold that acts) and an answer below
400. A country, network, JA4 or User-Agent family is known once good
requests brought it in three different hours, and forgotten after two
weeks without one. A route gets a series of its own the same way, up to 30
a host; what a scanner sprays counts under `*`.

## When it speaks

Each minute, tempeh holds the last five closed minutes against the hour's
normal. It judges a minute once the next has passed too, so the decisions
other workers made in it have arrived and every worker judges the same.
A rise is an anomaly when it is at least twice the normal, more than four
standard deviations above it, and over a floor (30 requests a minute, 20
clients or new values, 10 errors or blocks), and both the five minutes and
the last one are. It opens after three such minutes in a row and ends after
five without. A host whose requests fall to a fifth of a normal of 30 a
minute or more is one too.

A new value counts only when most of the requests bring it: many visitors
from networks the host never saw at once, not a few among many.

A flood on one route shows on that route. The whole host's anomaly of the
same metric, which the route accounts for, is not said again.

## On the page

Each open anomaly is a card for its host and route, a line for each metric
that left its normal. Its big figure says how far: *16×* the normal, or
*−91%* for a drop. Beside it is the last hour of the metric as a line over
the dashed normal, with where the anomaly began marked; pointing at it
says the minute. Under a rise, a bar says how much of its requests tempeh
stops now, over the last five minutes.

*details* shows the metric minute by minute around the anomaly, and what
the decisions in memory from its time say: countries, networks, JA4
fingerprints, User-Agent families, paths, clients and what tempeh did, the
values the host's good traffic never brought marked *new*. *show the
decisions of its time* opens them in the decision list.

**Once you made a rule from it.** A rule added from an anomaly's
suggestions carries the tag `anomaly:<id>`, and the card names it: in
shadow or enforced, and how many requests it stopped, or would have.
*show the rule* opens it under Rules, and *enforce* switches it on. Such
cards move under *With a rule made from them*, after the ones nobody took
up yet. The anomaly itself stays until the traffic is normal again: a rule
in shadow stops nothing, and even one that blocks leaves the requests
coming until the attacker gives up. The card shows both, the rule's hits
and how much tempeh stops now. A rule names the anomaly it was added
from: a later anomaly on the same host that the same rule would stop
shows it among the suggestions in its details, not on its card.

*The last week* draws every anomaly of the last seven days on a row for
its host and route, a rise in yellow and a drop in red, an open one
breathing, so a scan that comes back each night shows as a pattern. The
table under it says the same in words. Anomalies that ended stay a week.

`GET /v1/anomalies` lists them, how far each host's normal got, the rules
made from each, and for an open one its last hour (`spark`, from
`spark_from`) and the share tempeh stops (`stopped`); `added` are the
suggested rules loaded, by id. `GET /v1/anomalies/{id}` is one with its minutes
and evidence (viewer).

## Alerts

The `anomaly` alert says when anomalies open and end, one message a host:

```text
traffic anomaly: shop.example.com
shop.example.com /login: 312 requests a minute, normally 20 at this hour
since 14:02 UTC, the normal learned from 9 days
```

It is on by default in `notify.events`. Several workers see the same
traffic, so the one that claims an anomaly first in Redis sends its alert.

## In rules

With `anomalies.signal: true`, rules read what was learned of the host's
traffic:

| Field | What it is |
| --- | --- |
| `anomaly.host` | an anomaly is open on the request's host |
| `anomaly.route` | one is open on its route |
| `anomaly.metrics` | their metrics: `requests`, `status_4xx`, `status_5xx`, `clients`, `novel_country`, `novel_network`, `novel_ja4`, `novel_ua_family` |
| `anomaly.new` | what the request brings that the host's good traffic never brought: `country`, `network`, `ja4`, `ua_family` |

During a credential stuffing wave, challenge only the new on the login:

```yaml
id: login-in-a-storm
title: Challenge new networks on the login while the host's traffic is far from normal
when: >
  anomaly.host && "network" in anomaly.new
  && req.route == "/login"
action: challenge
```

Rules read rises only: a host whose visitors fell away (a drop) is no flood
to them. They read no `blocked`, and the errors count only what the site
answered: a rule that challenges during an anomaly would otherwise raise
the very metric that keeps it open. A host past `stats.max_hosts`, and a
request without a host, read nothing.

It is off by default, and the fields are empty then, so a rule that reads
them loads either way. A rule that acts on an anomaly acts on everyone who
comes during it, so challenge, tarpit or score rather than block, and try
it in shadow first. `anomaly.new` stays empty until the host has learned a
week of the hour: before, every visitor is new. A new network alone is no
attack; people come from new places every day. What comes from the address
(`country`, `network`) is hard to fake; a User-Agent family is what the
client says, and a JA4 can be imitated, so an attacker who copies a
browser well is not `new` there. A reload takes the setting
up. The trace of a decision, on the dashboard and in `tempeh ctl why`,
says what the signal told the rules.

## Poisoning it

Someone who knows tempeh learns could try to teach it that their flood is
normal. Three things stand in the way. It learns only from good traffic,
so a flood tempeh blocks or scores teaches nothing. An hour far above its
normal teaches only up to the normal plus three standard deviations, so
tomorrow's normal moves a little, never to the flood: raising it takes
weeks of floods that are each no anomaly. And a value is known only after
three different hours, so a burst does not make its network familiar.
What it cannot stop: an attacker who passes for good traffic for weeks
teaches as a visitor would, and one who sends many different values in
allowed requests can push not yet known ones out of the 512 kept, so real
new visitors stay new a little longer.

## Where it is kept

What was learned is written every hour, and when tempeh stops, to
`learned-traffic.json.gz` next to the [stats of past
days](built-in-dashboard.md#all-of-it-past-the-retention), and with
[Redis](several-hosts-redis.md#several-hosts-redis) to the
`learned-traffic` key, so a restart or a rollout keeps it. The minutes
come back from the decisions a restart replays. An anomaly still
going comes back from them as it was, with its start, and is not said
again; its end is. Every worker learns from every worker's decisions, so
each knows the same.

## Patterns: rules from an attack

What an attack's requests have in common, and good requests do not, can be
a rule. tempeh reads it from the suspicious requests in memory, those it
stopped, a shadow rule wanted stopped, or that scored at least what a good
request stays under, and holds every combination of one to three of their
features against the good requests in memory:

| Feature | The rule says |
| --- | --- |
| a tool or library | `client.ua_family == "sqlmap"`, or the whole user-agent `req.ua == "…"` |
| a TLS or HTTP/1.1 fingerprint | `tls.ja4 == "…"`, `h1.fingerprint == "…"` |
| a network, a country, a category | `client.asn == 14061`, `client.country == "BR"`, `client.category == "tool"` |
| where it went | `req.route == "/orders/:id"`, `req.path_normalized == "/wp-login.php"`, `req.method == "POST"`, `req.host_normalized == "…"` |

A combination is suggested when at least 20 of the suspicious requests had
it and no good request did. The fewest suggestions that cover the most are
listed, up to five; between two that match as many, the one that says who
sent them (the tool, the TLS library, the network) comes before the one
that says where they went, so the rule follows the attacker to the next
path. A visitor's 404 is no attack: a request tempeh let through with a low
score is neither suspicious nor good.

They are under *Patterns of the last hour*, and in an anomaly's *details*
as *Rules that would stop it*, where every rule starts with the anomaly's
host. Each says how many requests it matches, how many of those tempeh
stopped already, and how many good requests it was held against. *test it*
loads it into [Test a rule](sigma-rules.md#adding-rules-at-runtime), *add in shadow*
adds it as a rule that records what it would do. tempeh never adds one by
itself. A suggestion whose rule is loaded already says how it stands
instead, in shadow or enforced with its hits, and comes last. A rule from
an anomaly holds on its host, so it has another id than the same pattern
of the last hour, which holds on every host. `GET /v1/patterns?window=1h`
lists them, with `rule` on each one added already (viewer; a window from
1m to 24h, read again at most once a minute; the rules' state is read on
each request).

```yaml
id: pattern-2a2092e446
title: "Block user-agent family sqlmap"
when: >
  client.ua_family == "sqlmap"
action: block
```

One made from an anomaly starts with its host and names it:

```yaml
id: pattern-80260911ed
title: "Block host shop.example.com, user-agent family sqlmap"
when: >
  req.host_normalized == "shop.example.com"
  && client.ua_family == "sqlmap"
action: block
tags: ["anomaly:1x3k9qz2mvb0a-q8c0f4"]
```

### Poisoning the suggestions

An attacker could try to make tempeh suggest a rule against its users:
attack with what they look like. A suggestion must match no good request
in memory, so whatever the users share stays out of it. A country,
network, JA4, User-Agent family or route the host's good traffic brought
in the last two weeks is never a suggestion alone, nor with only a host, a
method or a category beside it, and those three never stand alone either.
Verified bots are left out of what patterns are read from. A value the
decision log cut short, or that is not valid UTF-8, is no feature: a rule
with it would match nothing live. The search is bounded, in the features
it combines and the combinations it counts, so varied values from many
addresses cost it no more than a few.

## How it is tested

Besides the tests of each piece, `internal/learn/scenario_test.go` plays
staged attacks against eight days of a shop's ordinary traffic (browsers
from the usual networks, more in the evening than at night) and holds what
opens and what is suggested against what the attack was:

| Scenario | What has to happen |
| --- | --- |
| Credential stuffing: new networks post to `/login` with a browser's user-agent and a script's TLS, 401 | requests and client errors on `/login`, new networks and JA4 open; the rule names the script's JA4 or header order |
| A scan: one tool, hundreds of paths the shop never had | client errors, blocks and a new User-Agent family open; the rule names the tool |
| A scraper spread over residential addresses, a headless browser's TLS, every product page | requests and clients on `/products/:id` open; the rule names the headless JA4 |
| A newsletter: three times the shop's own visitors | nothing new, and no rule against them |
| Growth of 5% a day for two weeks | no anomaly, and ten times the traffic afterwards still opens one |

In every scenario no suggested rule may stop an ordinary visitor. Run them
with `go test ./internal/learn/ -run Scenario`.
