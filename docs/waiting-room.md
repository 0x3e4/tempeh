# Waiting room

A launch, a ticket sale, a link that goes round, or an attack that gets
past the rules: more visitors than the site can serve at once. Without a
waiting room, everyone gets slow pages and errors. With it, the host takes
as many visitors as it can serve, and the others wait their turn on a page
of tempeh's, in the order they came.

```sh
tempeh ctl wait shop.example.com -for 2h -reason "launch"
tempeh ctl wait off shop.example.com
```

Or *Open the waiting room* in the protection menu at the top of the
dashboard. Like a bypass, it ends by itself, after at most 24 hours, and
`notify` tells people when it opens and closes (`bypass` in
`notify.events`). How many visitors a host takes:

```yaml
waiting_room:
  active: 1000         # visitors inside at once, per host
  idle: 5m             # a visitor without a request this long has left
  cookie: tempeh_room
  hosts:
    shop.example.com: { active: 300 }
    "*.example.net": { active: 50 }
```

Applied on reload. While the room is open and the host is not full,
nobody waits: a visitor comes straight in.

## How it works

| | |
|---|---|
| Inside | a visitor who came in keeps its place while it is active: a request within `idle`. Its place is a cookie, bound to its network (/24, /64) and the host. |
| Full | a browser that comes then gets a ticket, the next number in the host's queue, and the waiting page: how many are ahead and about how long it takes, measured on how fast the queue moved lately. |
| The page | refreshes itself every 15 seconds, without JavaScript, on the same address: when it is the visitor's turn, that address loads. |
| Letting in | every second, one worker lets in as many tickets as places came free. A place let in is held for its visitor for 45 seconds; one who left does not come, and the place is free again. |
| One ticket an address | an address (IPv6: its /64) that comes again without its cookie gets the ticket it holds, so a client cannot push the others back with many. |
| Not a browser | an API client, a script or a crawler, verified bots too, comes through while there is room and holds no place; while visitors wait, it gets `503` with `Retry-After`. A request that carries a place, such as a page's own XHR, comes through. |

The waiting room comes after the rules. What a rule blocks, challenges or
tarpits is answered so; only what they let through waits. A request that
waits is a decision like any other: *challenge*, by the rule
`waiting-room`, with the ticket and how many are ahead in its reason and in
`room` (`state`: `inside`, `let_in`, `waiting`, `full` or `passed`).

With [Redis](several-hosts-redis.md#several-hosts-redis), all workers keep
one queue per host: the places, the tickets and the address that holds
each. Without it, each worker keeps its own, and `active` is each
worker's. If Redis does not answer, the request goes through rather than
keep everyone out, counted in `tempeh_room_store_failed_total`.

> [!NOTE]
> A waiting room for `all` hosts with `hosts` empty keeps a queue for
> every name it is asked for. List the names in `hosts`, or open it for
> the hosts that need it.

## Watching it

`tempeh_room_active`, `tempeh_room_capacity` and `tempeh_room_waiting`
per host, as each worker last read its queue. The decisions page finds
those that waited with `rule:waiting-room`.
