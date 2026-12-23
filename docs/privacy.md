# Privacy

tempeh judges clients by their address, so by default it keeps the address
in what it records. With `privacy.addresses: pseudonymize` it keeps a
pseudonym instead, `ip-k3j9x2m4qa7b`, in everything it keeps, ships and
shows, and the address only in memory, for the request at hand:

```yaml
privacy:
  addresses: pseudonymize   # keep (the default): the addresses as they are
```

| Where | With `pseudonymize` |
|---|---|
| The decisions: `events.jsonl`, the dashboard, `ctl events` and `ctl why`, the Redis stream, log shipping, shared links | the pseudonym, in the client and in `X-Forwarded-For`, `Forwarded`, `X-Real-IP` and the CDN headers; a network as `net-…` |
| The stats and past days (top clients) | the pseudonym |
| The audit log, tempeh's own log, Apprise alerts | the pseudonym |
| The counts shared through Redis (clients, networks, correlation groups, logins, MCP rates) | the pseudonym |
| `offenders.json` ([repeat offenders](how-a-decision-is-made.md#repeat-offenders)) | a pseudonym that stays the same across days (below) |
| MCP grants (`mcp-grants.json`, Redis) and sign-in requests waiting for one | for where a grant was allowed from, a pseudonym of the /24 or /48 that stays the same across days; for a waiting request, the pseudonym |
| Bans (`bans.json`) and the kernel blocklist | **the address** (below) |
| Where the dashboard was used from in the last day (`signed-in.json`, or Redis), written down while [`edge_push`](blocking-at-the-cdn.md#blocking-at-the-cdn) is on; each goes at most 25 hours after its last use | **the address** (IPv6: its /64), so that a ban of it is not handed on to the CDN |
| The list at the CDN (Cloudflare, Fastly or AWS WAF), with [`edge_push`](blocking-at-the-cdn.md#blocking-at-the-cdn) on: the bans handed on, until each ends | **the address**, the ban's id and its end; at AWS WAF the address alone |
| Rules made with *always allow* | the address in their condition; their id and title a pseudonym |
| What the rules see, countries and networks (ASN) | the address, in memory, for the request at hand |

**Repeat offenders** keep a pseudonym that stays the same across days,
under a second key that does not change: they have to recognise a client
for `forget`. A client is kept until `forget` has passed after its last
ban, no longer. Meanwhile, whoever holds the key file can test addresses
against it, and so tell which client a banned one was.

**Bans and the kernel blocklist** keep the address, because blocking needs
it: nftables drops packets by address, and a CIDR ban matches by address.
A repeat offender's ban ends after at most `max` (24 h), a kernel
escalation after `kernel.escalate_ttl` (10 min); an operator's ban is that
operator's decision.

**Rules made with *always allow*** hold the address in their condition,
since that is what they let through, as a ban holds it. Their id and title,
which the decisions record, are a pseudonym.

**Countries and networks** are taken from the address before it goes.

## Accounts and sessions

The accounts a [login](logins.md#logins) names are pseudonyms too, an
HMAC with `login.key`, whatever `privacy.addresses` says, and the password
is never looked at. A session a good login started is kept as an HMAC of
its cookie. Its account stays in memory: the decisions of the requests
that carry the session name the session's pseudonym, never the account,
so the log holds no history of what an account did. Set
`login.sessions.enabled: false` and tempeh follows no session.

For [unusual logins](logins.md#unusual-logins), tempeh keeps per account
pseudonym where its good logins came from: countries (and the last one), network numbers, a
hash of the browser family and TLS fingerprint, and when each was last
seen, for 90 days (`login.unusual.forget`). No address and no name. Set
`login.unusual.enabled: false` and it keeps none.

While a [waiting room](waiting-room.md#waiting-room) is open, the ticket
each address holds is kept for a day, under the address (IPv6: its /64),
or its pseudonym with `privacy.addresses: pseudonymize`: in memory, or in
Redis with several workers.

## How the pseudonyms are made

A pseudonym is a keyed hash (HMAC-SHA256) of the address. The key changes
every day (UTC), and each day's key is a hash of the day before's, which is
then thrown away.

A client keeps its pseudonym for the day, on every worker, so a day's
decisions still add up per client. The workers share the key through the
data volume in `privacy-key.json`, or Redis. Without a data directory or
Redis the key lives in memory, and every start makes a new one.

From today's key yesterday's cannot be computed: once a day is over, its
pseudonyms point to no address, not even for whoever has the key file. The
one exception is the repeat offenders, kept under a key that does not
change for as long as `forget` keeps them (see above).

## What pseudonyms do not protect

> [!IMPORTANT]
> Whoever has today's key, an operator with access to the host, can try
> every IPv4 address against today's pseudonyms: there are only four
> billion. The mode protects what was kept and shipped afterwards, in your
> SIEM and backups, not the running day from the operator.

Requests carry the address to your upstream as before (`X-Forwarded-For`,
`X-Real-IP`); your app's logs are your app's.

## Working with pseudonyms

**Filters.** `ip=` on the dashboard, `/v1/events` and `ctl events` takes a
pseudonym, or an address, which tempeh turns into today's pseudonym, and so
does the search for an address (`client_ip:203.0.113.7`, the address as a
word, or written as `/32` or `/128`), also in a header that carries
addresses (`headers.x-forwarded-for:203.0.113.7`). A network or a pattern of addresses
(`203.0.113.0/24`, `203.0.113.*`) can't be filtered, with or without a
field, nor in such a header: the events name no address. Nor can an address inside other text
without a field (`203.0.113.7:443`, `[2001:db8::7]`, `"from 203.0.113.7"`):
give the address alone, or the field it is written in (`path:`).

**Acting on a client.** *Ban*, *forgive* and *always allow* in a trace,
and `POST /v1/bans` with `{"kind": "ip", "value": "ip-…"}`, take the
pseudonym the dashboard shows. Each worker remembers which address a
pseudonym stands for: in memory only, for today and yesterday, for the
last 200,000 to 400,000 clients it saw (the latest push the oldest out).
For an older one, or after a restart, give the address.

Addresses in `X-Forwarded-For` and the other headers are not kept in that
memory, so no client fills it with a list.

**Rules** see the address as before. `client.net` is the network's
pseudonym, since it is also what the network's counts are shared under. A
rule test over recorded decisions, and `simulate`, replay pseudonyms: a
rule on `req.ip` matches no recorded decision.

**Status.** **system** → **status** and `ctl status` say *client
addresses: pseudonymized, key of 2026-11-14*. Switching the mode needs a
restart; decisions recorded before keep what they had.

---

