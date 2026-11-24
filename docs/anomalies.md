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
| client errors, server errors | answers 400 to 499, 500 and up |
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
that left its normal. *details* shows the metric minute by minute against
the dashed normal, and what the decisions in memory from its time say:
countries, networks, JA4 fingerprints, User-Agent families, paths, clients
and what tempeh did, the values the host's good traffic never brought
marked *new*. *show the decisions of its time* opens them in the decision
list. Anomalies that ended stay a week.

`GET /v1/anomalies` lists them and how far each host's normal got, and
`GET /v1/anomalies/{id}` one with its minutes and evidence (viewer).

## Alerts

The `anomaly` alert says when anomalies open and end, one message a host:

```text
traffic anomaly: shop.example.com
shop.example.com /login: 312 requests a minute, normally 20 at this hour
since 14:02 UTC, the normal learned from 9 days
```

It is on by default in `notify.events`. Several workers see the same
traffic, so the one that claims an anomaly first in Redis sends its alert.

## Poisoning it

Someone who knows tempeh learns could try to teach it that their flood is
normal. Three things stand in the way. It learns only from good traffic,
so a flood tempeh blocks or scores teaches nothing. An hour far above its
normal teaches only up to the normal plus three standard deviations, so
tomorrow's normal moves a little, never to the flood: raising it takes
weeks of floods that are each no anomaly. And a value is known only after
three different hours, so a burst does not make its network familiar.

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
