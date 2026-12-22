# Blocking at the CDN

Behind a CDN, a banned client still reaches you: the CDN passes its
requests on, and tempeh refuses each one. `edge_push` is for handing the
bans of addresses on to the CDN, so it refuses them at its edge.

> [!IMPORTANT]
> This release is the first half. It reads a list at Cloudflare and shows
> which bans the list would hold and which stay here. It writes nothing
> there, so no visitor is refused by it. `mode: on` is not accepted yet.

```yaml
trusted_proxies: [cloudflare]
edge_push:
  mode: dry_run                                      # off (the default) or dry_run
  cloudflare:
    account_id: 0123456789abcdef0123456789abcdef
    list_id: fedcba9876543210fedcba9876543210
    token_file: /run/secrets/cloudflare-lists
```

A reload takes changes up. The settings are only in tempeh.yaml: neither
the dashboard nor a restored snapshot changes which list refuses clients.

## Setting it up at Cloudflare

1. **A list for tempeh alone.** In the account's *Settings*, under
   *Lists*, create a new list of IP addresses, such as `tempeh_blocks`,
   and leave it empty. The Free plan has one list with 10,000 entries.
2. **A token that may only read lists.** Create an API token with the one
   permission *Account Filter Lists: Read*, and under *Client IP address
   filtering* allow only your server's address. Put it alone into the
   file `token_file` names. tempeh refuses the Global API Key, which may
   do everything.
3. **The ids.** The account's id is on the overview page of each of its
   domains, under *API*. The lists' ids come from the API:

```sh
curl -H "Authorization: Bearer $(cat cloudflare-lists)" \
  https://api.cloudflare.com/client/v4/accounts/<account_id>/rules/lists
```

Then look:

```sh
tempeh ctl edge-push        # the bans for the list, those held back, how the list is
tempeh ctl edge-push sync   # read the list now, not at the next resync
```

tempeh accepts a list only if every entry on it is its own; it knows them
by their comment, `tempeh ban 3f9a… until 2027-01-02T12:00:00Z`. So an
allow list named by mistake is refused, unless it is empty: that looks
like a new list. Make sure that no rule which lets clients in (*Skip*,
*Allow*) uses tempeh's list.

## What is handed on

Bans of an address or a range, whoever made them. tempeh cannot let back
in whom it never sees, so these stay in tempeh, where they hold as ever:

| `ctl` and the API say | The ban |
| --- | --- |
| `no_address` | is of a fingerprint or a swarm: the list holds addresses |
| `source` | is by someone `sources` leaves out |
| `short` | was made for less than `min_ttl` |
| `wide` | is wider than an IPv4 /16 or an IPv6 /32 |
| `not_public` | is of a private or reserved address |
| `protected` | touches one of `trusted_proxies`, a CDN tempeh knows, `never`, `kernel.never_escalate` or `dashboard.mcp.allow_from` |
| `signed_in` | touches an address the dashboard was used from in the last 24 hours |
| `covered` | is inside another ban that lasts as long and comes first |
| `full` | is beyond `max_entries` |

When there is no room for all, bans a person made come first, then those
of [MCP clients](mcp-access-to-tempeh.md#mcp-access-to-tempeh), then
tempeh's own; among those, the longest first.

`signed_in` keeps you from being locked out of the dashboard you would
lift the ban on. For it, tempeh writes down the addresses the dashboard is
used from while `edge_push` is on, and drops each a day after its last use
([Privacy](privacy.md#privacy)). With several workers, turn `edge_push` on
at each one that serves the dashboard: one that has it off writes none
down.

Someone who has not used it for a day is not covered: put fixed addresses
into `never`.

## Settings

| Key | Default | |
| --- | --- | --- |
| `mode` | `off` | `dry_run` reads the list and shows what it would hold |
| `cloudflare` | | `account_id`, `list_id`, `token_file` |
| `sources` | all four | `manual`: made by a person, a confirmed proposal too; `mcp`: by an MCP client itself; `offender`: [repeat offenders](how-a-decision-is-made.md#repeat-offenders); `canary`: the [agent canary](ai-bots-and-agents.md#the-agent-canary) |
| `min_ttl` | `10m` | shorter bans stay here; 1m to 720h |
| `max_entries` | `5000` | 1 to 50000; Cloudflare's Free plan takes 10,000 in all |
| `never` | | addresses and ranges that are never handed on |
| `resync` | `15m` | how often the list is read; 5m to 24h |

With several workers one of them reads the list and the others learn of
it, through the data directory or Redis. Workers with a token of their own
each read it themselves.

A list that cannot be used is read again after 5 minutes, or when
Cloudflare asks for it, at most an hour later. The worker that finds it so
says why in its log, once until the list is right again.

The state is in `GET /v1/edge-push`, `/v1/status` and the
[metrics](reporting-and-grafana.md#prometheus-and-grafana) `tempeh_edge_push_*`.

## With pseudonymized addresses

`privacy.addresses: pseudonymize` and `edge_push` go together. A ban
always keeps its address, as blocking needs it. In a dry run none leaves
tempeh. When the list holds an entry tempeh did not make, the error then
does not name its address.
