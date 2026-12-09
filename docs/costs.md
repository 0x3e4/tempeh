# Costs

Two hundred requests a minute to a static page cost an upstream nothing;
two hundred blame views on a forge, searches through every filter
combination or report exports can take it down. tempeh puts a price on each
request, in **typical requests of its host**: 1 is what the host usually
takes, 20 a request that kept the upstream twenty times as long.

```yaml
costs:
  default: 1            # a request nothing is known about yet
  routes:
    - path: /search
      cost: 10
    - host: git.example.com
      path: /*/*/blame/**
      cost: 25
  learn: true
  max_routes: 5000      # learned routes kept; idle ones go after an hour
```

`costs.default` and `costs.routes` apply on reload; `learn` and
`max_routes` are read at startup.

## Fixed costs

For the routes you know are expensive, list them in `costs.routes`. The
first match wins. The path must start with `/` and is matched against the
normalized path: `*` stands for one segment (or part of one, as in
`*.php`), and a final `**` for any number of them (`**` only at the end).
`host` is optional; `*.example.com` includes the subdomains. A cost, like
`costs.default`, is between 1 and 1000.

## Learned costs

For everything else, tempeh measures how long the upstream takes to send
the response headers. It compares that with the host's typical time: the
median of the per-minute medians over the last hour.

- **Hard to game.** A crawl of expensive pages can't make itself typical
  unless it is most of the traffic for half an hour. A host that stays
  slow for good becomes typical within the hour.
- **Relative.** A slow forge and a fast static site use the same scale.
- **Capped** at 50. 5xx answers teach nothing.
- **The upstream's time only.** A request the client paced (its answer
  began before all of the body came, or tempeh waited more than 50 ms
  for the body) teaches nothing: a slow upload is no expensive page, and
  a body held back while the upstream works makes no page look cheap.
  The client still pays for the whole time it took.
- **Routes** are the path with its ids collapsed: numbers, commit hashes,
  UUIDs and tokens become `:id`, so `/alice/shop/blame/74b95be/go.mod` is
  the route `/alice/shop/blame/:id/go.mod`. Once a route has 20 answers
  (and its host 50), its learned cost is known before the request goes
  upstream.

> [!NOTE]
> Right after a start, until the first minute is complete, the current
> minute's median stands in: a flood that is already running then counts
> as typical for a while.

## Costs in rules

| Field | Meaning |
|---|---|
| `req.route` | the request's route |
| `req.cost` | what it is expected to cost: fixed, else learned for its route, else `costs.default` |
| `client.cost_1m` | what the client's requests cost in the last minute |
| `swarm.cost_1m` | the same for its [swarm](swarms.md#swarms) |

A request counts its expected cost when it arrives, forwarded or not, and
whatever it cost beyond that once the upstream has answered. The default
rules, both in shadow mode:

```yaml
  - id: expensive-client          # tarpit
    when: >
      client.cost_1m > 600 && client.cost_1m > 2 * client.rate_1m
      && !client.bot_verified && !mcp.endpoint

  - id: expensive-swarm           # challenge
    when: >
      swarm.cost_1m > 3000 && swarm.cost_1m > 2 * swarm.rate_1m && swarm.ips_1m >= 20
      && swarm.spread > 0.5 && swarm.cookieless > 0.9 && swarm.refererless > 0.8
      && !client.bot_verified && !mcp.endpoint
```

The `2 * rate_1m` condition leaves many cheap requests to the rate rules:
these two are about clients whose requests are expensive.

## Watching costs

The dashboard's *Expensive routes* table lists the learned routes that take
longest compared with their host, with the typical times; a click shows a
route's decisions. The trace and `tempeh ctl why` show what a request was
expected to cost and what it spent. `GET /v1/costs` returns the same list.

- **Several workers** learn on their own and come to the same costs; budgets
  count per worker, like [swarms](swarms.md#swarms).
- **Bounded.** At most 1,000 hosts and `costs.max_routes` routes are learned.
  Made-up paths fill the table only until it is full, and routes nobody
  asked for in an hour make room.

---

