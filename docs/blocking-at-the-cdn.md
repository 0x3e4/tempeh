# Blocking at the CDN

Behind a CDN, a banned client still reaches you: the CDN passes its
requests on, and tempeh refuses each one. `edge_push` hands the bans of
addresses on to a list at Cloudflare, Fastly or AWS WAF, and a rule there refuses
them at its edge. AWS WAF does it for CloudFront and for load balancers.

It takes load off your server and your line. It protects nothing more: every
ban holds in tempeh too, whatever becomes of the list.

> [!IMPORTANT]
> Who is refused at the CDN never reaches tempeh, so tempeh cannot let them
> back in. When a ban ends or is lifted, it has to take the address off the
> list, and the CDN may put that off, Cloudflare as a rule for minutes and now
> and then for a day or longer. See [When the CDN throttles](#when-the-cdn-throttles)
> before you turn it on.

```yaml
trusted_proxies: [cloudflare]
proxy_proof:                                         # see below
  cloudflare: {header: X-Origin-Proof, secret_file: /run/secrets/cdn-proof, require: true}
state: {bans_file: /data/bans.json}                  # or cluster.redis
edge_push:
  mode: dry_run                                      # off (the default), dry_run or on
  cloudflare:
    account_id: 0123456789abcdef0123456789abcdef
    list_id: fedcba9876543210fedcba9876543210
    token_file: /run/secrets/cloudflare-lists
```

In place of `cloudflare` it is `fastly` [at Fastly](#setting-it-up-at-fastly) and
`aws_waf` [at AWS WAF](#setting-it-up-at-aws-waf). tempeh keeps one list, at one
CDN.

A reload takes changes up. The settings are only in tempeh.yaml: neither
the dashboard nor a restored snapshot changes which list refuses clients.

**Set up `proxy_proof` first**, with `require: true`. Without it anyone with
an account at the CDN can send you requests that seem to come from someone
else, and get that person banned. So until a request has come with the proof,
only bans a person made go to the list, and the others are held back as
[`unproven`](#bans-without-a-proof). See [Prove it is your
account](behind-a-cdn.md#prove-it-is-your-account).

## Setting it up at Cloudflare

1. **A list for tempeh alone.** In the account's *Settings*, under
   *Lists*, create a new list of IP addresses with `tempeh` in its name or
   description, such as `tempeh_blocks`, and leave it empty. The Free plan
   has one list with 10,000 entries.
2. **A token for lists.** Create an API token with the permissions *Account
   Filter Lists: Read* and *Edit*, and under *Client IP address filtering*
   allow only your servers' addresses. For a token of the account's own,
   Cloudflare calls them *Account Rule Lists*. A dry run needs *Read* alone.
   Put the token alone into the file `token_file` names.
3. **The ids.** The account's id is on the overview page of each of its
   domains, under *API*. The lists' ids come from the API:

```sh
curl -H "Authorization: Bearer $(cat cloudflare-lists)" \
  https://api.cloudflare.com/client/v4/accounts/<account_id>/rules/lists
```

The token reaches every list of the account, as Cloudflare has none for a
single one. tempeh refuses the Global API Key, which may do everything.

Then [look at it](#a-look-before-anything-is-written).

## Setting it up at Fastly

This is for a CDN service with VCL. A Compute service has no such ACLs.

```yaml
edge_push:
  mode: dry_run
  fastly:
    service_id: SU1Z0isxPaozGVKXdv0eY
    acl_id: 6tUXdegLTf5BCig0zGFrU3
    token_file: /run/secrets/fastly-acl
```

1. **An ACL for tempeh alone.** Clone the service's active version, and under
   *Access control lists* create one with `tempeh` in its name, such as
   `tempeh_blocks`. Leave it empty and activate the version. From then on the
   entries change without a new version. An ACL has room for 1000, unless
   Fastly's support raises that: then set `max_entries`.
2. **A token for the service.** Create an automation token under *Account →
   API tokens* with access to this service alone. A dry run needs the scope
   `global:read`, `mode: on` needs `global`. Put the token alone into the file
   `token_file` names.
3. **The ids.** The service's id stands under its name. The ACL's id comes from
   the API, with the number of the active version:

```sh
curl -H "Fastly-Key: $(cat fastly-acl)" \
  https://api.fastly.com/service/<service_id>/version/<number>/acl
```

> [!WARNING]
> Fastly has no scope for ACLs alone. Who has a token with `global` can change
> the whole service, its VCL and origins too. Keep it to this one service, and
> let it expire. When it has, the list stays as it is: renew it in time.

Then [look at it](#a-look-before-anything-is-written).

## Setting it up at AWS WAF

AWS WAF keeps IPv4 and IPv6 addresses in an IP set each. tempeh takes both
together for its one list.

```yaml
trusted_proxies: [cloudfront]
edge_push:
  mode: dry_run
  aws_waf:
    ipv4_set: arn:aws:wafv2:us-east-1:123456789012:global/ipset/tempeh-v4/a1b2c3d4-5678-90ab-cdef-111111111111
    ipv6_set: arn:aws:wafv2:us-east-1:123456789012:global/ipset/tempeh-v6/a1b2c3d4-5678-90ab-cdef-222222222222
    credentials_file: /run/secrets/aws-waf
```

1. **Two IP sets for tempeh alone.** In AWS WAF under *IP sets*, *Create IP set*,
   make one for IPv4 and one for IPv6, with `tempeh` in both names and no
   address in them. Their region is *Global (CloudFront)*, or that of your [load
   balancer](#a-load-balancer-without-cloudfront). If your site has no IPv6, leave
   `ipv6_set` out: bans of such addresses then stay in tempeh, as `no_ipv6`.
2. **Their ARNs.** AWS's command line shows them, with a login of your own:
   `aws wafv2 list-ip-sets --scope CLOUDFRONT --region us-east-1`, or
   `--scope REGIONAL` with your region.
3. **A key for these two.** Create an IAM user with the policy below and nothing
   else, and an access key for it. A dry run does without `wafv2:UpdateIPSet`.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["wafv2:GetIPSet", "wafv2:UpdateIPSet"],
    "Resource": ["<the ARN for IPv4>", "<the ARN for IPv6>"],
    "Condition": {"IpAddress": {"aws:SourceIp": ["203.0.113.7/32"]}}
  }]
}
```

The condition lets the key work only from the public addresses your servers are
seen with. tempeh asks AWS straight from there: not by an HTTP proxy, nor by a
VPC endpoint with private addresses.

The key goes into the file `credentials_file` names, as AWS's own tools keep it:

```ini
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

A temporary key has an `aws_session_token` too. tempeh reads the file when it
starts and on reload, so reload it with each new key. In a container, write into
the file that is there: one put in its place shows only after a restart. tempeh
does not fetch the key of an EC2, ECS or EKS role itself.

> [!WARNING]
> Both sets are tempeh's as a whole: an address in them has no comment to know
> it by. tempeh takes out whatever someone else adds. For addresses you block by
> hand, make a set of your own.

tempeh takes over only an empty set, and marks it as its own in the
description. A set with addresses in it that never had this mark stays as it is.
If Terraform made the sets, give them
`lifecycle { ignore_changes = [addresses, description] }`, or it empties them
each time it runs.

The console shows the addresses alone. Which ban each is for says `tempeh ctl
edge-push`.

Then [look at it](#a-look-before-anything-is-written).

### A load balancer without CloudFront

Take IP sets of the load balancer's own region (`regional` in the ARN), and put
its addresses into `trusted_proxies`. It needs no `proxy_proof`: another AWS
account cannot send requests through your load balancer, as it can through
CloudFront.

With a CDN in front of the load balancer, the web ACL there sees the CDN's
addresses. Block at the CDN then: for CloudFront with global sets.

## A look before anything is written

Behind Cloudflare, Fastly and CloudFront,
[`./setup.sh`](behind-a-cdn.md#with-setupsh) asks for the ids and the token or
key, and writes the settings as a dry run. Then:

```sh
tempeh ctl edge-push        # the bans for the list, those held back, how the list is
tempeh ctl edge-push sync   # read the list now, not at the next resync
```

Whatever the CDN put off stays put off: `sync` then shows the last look, as
it does within a minute of one.

tempeh uses a list only if every entry on it is its own. It knows them by
their comment, `tempeh 1a2b3c4d ban 3f9a… until 2027-01-02T12:00:00Z`, where
`1a2b3c4d` stands for this tempeh. So an allow list named by mistake is
refused, and so is one another tempeh uses: give each its own. At AWS WAF it goes
by the [mark of the set](#setting-it-up-at-aws-waf) instead. Make sure
that no rule which lets clients in (*Skip*, *Allow*, or VCL that does) uses the
list.

## Turning it on

Leave `dry_run` on for a day. It shows what the list would hold, and tempeh
learns where the dashboard is used from, so as not to hand that on.

Then set `mode: on` and reload. tempeh fills the list with at most
`max_adds_per_hour` bans in an hour.

The list refuses nobody yet: that takes a rule at the CDN.

With several workers, update all of them before you set `mode: on`, and
give all the same settings and the same token.

### The rule at Cloudflare

Each domain needs one, under *Security rules*, *Create rule*, *Custom rules*,
with this expression:

```text
ip.src in $tempeh_blocks
```

As its action take *Managed Challenge* first. A person who is on the list
too long then gets through, with a click at most, and scripts do not.
*Block* spares you the most, and refuses that person until the entry is
gone.

### The rule at Fastly

Add a VCL snippet to the service, *within subroutine* `recv`, and activate the
version:

```vcl
if (fastly.ff.visits_this_service == 0 && req.restarts == 0 && client.ip ~ tempeh_blocks) {
  error 403 "Forbidden";
}
```

The first two conditions matter with shielding: at the shield, `client.ip` is
Fastly's own address. Do not compare `Fastly-Client-IP`, which a client can
send itself.

### The rule at AWS WAF

In the web ACL in front of your site, add a rule that matches requests from an
address in one of the two sets. In the rule's JSON that is:

```json
{
  "Name": "tempeh",
  "Priority": 0,
  "Statement": {"OrStatement": {"Statements": [
    {"IPSetReferenceStatement": {"ARN": "<the ARN for IPv4>"}},
    {"IPSetReferenceStatement": {"ARN": "<the ARN for IPv6>"}}
  ]}},
  "Action": {"Count": {}},
  "VisibilityConfig": {"SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "tempeh"}
}
```

With one set alone, its `IPSetReferenceStatement` is the whole `Statement`. Put
the rule before those that allow requests, as AWS WAF stops at the first that
does.

`Count` refuses nobody and shows whom the rule would meet. Then take `Block`, or
`Challenge` or `CAPTCHA`, with which a person who is in a set too long still gets
through. AWS charges extra for these two.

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
| `no_ipv6` | is of IPv6 addresses, and `edge_push.aws_waf` names no `ipv6_set` |
| `unproven` | was not made by a person, and [someone else may have named its address](#bans-without-a-proof) |
| `covered` | is inside another ban that lasts as long and comes first |
| `crowded` | is one of tempeh's own, and eight others in the same IPv6 /48 are for the list already |
| `full` | is beyond `max_entries`, or finds its IP set of AWS's with 10,000 in it |

When there is no room for all, bans a person made come first, then those
of [MCP clients](mcp-access-to-tempeh.md#mcp-access-to-tempeh), then
tempeh's own; among those, the ones on the list already, then the longest.
A ban with less than five minutes left is not put on the list any more.

`crowded` keeps one machine from filling the list. An IPv6 /48 has 65,536
networks, and each can get itself banned.

`signed_in` keeps you from being locked out of the dashboard you would
lift the ban on. For it, tempeh writes down the addresses the dashboard is
used from while `edge_push` is on, and drops each a day after its last use
([Privacy](privacy.md#privacy)). With several workers, turn `edge_push` on
at each one that serves the dashboard: one that has it off writes none
down.

Someone who has not used it for a day is not covered: put fixed addresses
into `never`.

### Bans without a proof

`unproven` holds back tempeh's own bans and those of MCP clients, as nobody
looked at where the address came from. It ends once every CDN in
`trusted_proxies`, named or given by its addresses, has `proxy_proof` with
`require: true` and a request came with the proof. `tempeh ctl edge-push` names
the CDNs that are missing.

Bans made before that, or in the minute after, stay in tempeh until they end.
It starts anew, and such bans come off the list, after `tempeh ctl proof
forget`, a change of the proof's `header`, or a start of any worker without
`require: true`.

Bans a person made are handed on all the same, a confirmed proposal too.
Without the proof, make sure first that the address is not a made-up one.

Behind a Cloudflare Tunnel alone nobody else can name a visitor, so there is
nothing to prove: leave `cloudflare` out of `trusted_proxies`. If a proxy of
your own reads the visitor from Cloudflare's headers, tempeh cannot see that,
and holds nothing back: set `sources: [manual]`.

## On the dashboard

The *Bans* page says under *at the CDN* where each ban stands:

| | |
| --- | --- |
| on the list | the CDN has it, and refuses the address if a rule uses the list |
| waiting | it is to go there: a new ban does in one or two minutes |
| held back | it stays in tempeh, with [the reason](#what-is-handed-on) under it |
| would be listed | in a dry run: `mode: on` would put it there |
| not known | the list was not read yet, or the CDN has not said whether it took the ban |

Above the bans stand the list's numbers and what does not go as it should, first
of all people who are still refused though their ban is over. *System → Status*
has the same in one row.

When you lift a ban that is on the list, the page says that the CDN may refuse
the address a while longer. While everyone is let in, the notice at the top names
the list whose people still do not get through.

In `GET /v1/edge-push` the same is `on_list` of each entry: `true`, `false`, or
left out when it is not known.

## How the list is kept

One worker keeps the list, and another takes over when it is gone. A lifted
ban is off the list in one or two minutes when all goes well, one that ended
in up to five. Before every change tempeh reads the list again, and a change
counts only once the list shows it.

An entry's comment may name an older ban of the same address, or its end.
What counts is the ban in tempeh, not the comment.

At AWS WAF a change replaces the whole set. AWS makes it only if nobody changed
the set since tempeh read it, so nothing is written over unseen. It then takes
from seconds to a few minutes until the change holds everywhere, though the set
shows it at once.

While [everyone is let in](cli.md) by a bypass, no ban is added. Those on the
list stay refused at the CDN: to let them in too, switch off the rule there.

## When the CDN throttles

Cloudflare throttles changes to an account's lists, those made by hand too.
It publishes limits far above what tempeh does, but accounts were throttled
well below them, some for more than a day. No number is safe for certain,
so tempeh changes little at a time and waits longer after each refusal, up to
an hour.

Fastly allows a user or an automation token 1000 changes in an hour, and says
when the hour is over. tempeh makes far fewer, but every other tool with the
same token counts too: give tempeh its own.

AWS WAF takes one change in a second from the whole account, and tempeh keeps to
that. It names no limit for an hour or a day.

While it lasts, people whose ban is over stay refused at the CDN. tempeh
then adds nobody else, so that no more people are caught by it later. After 15
minutes it [sends an alert](alerts-apprise.md#alerts-apprise) of the kind `edge_push`,
and again each day.

**To let these people in at once, switch off the rule** that uses the list. At
Cloudflare that is no change to a list, so the throttle does not reach it. At
Fastly, activate a version without the snippet, or the one before it. At AWS WAF,
set the rule to `Count`.

If you cannot accept that risk, raise `min_ttl`: fewer and longer bans mean
fewer changes. At Cloudflare, *Managed Challenge* in the rule helps too. Never
put the word `crowdsec` into the name or description of a list there. Cloudflare
then allows it one change a day, and tempeh refuses such a list.

## Turning it off

Set `mode: off` and reload, but leave the list's settings and the token in place.
tempeh takes its entries off the list and says so in `tempeh ctl status`. Ten
minutes after the last one it looks once more, as a change the CDN made late
may have put some there, and then forgets the list. Only when the status says
nothing of it any more, remove the token.

It starts at once if the worker that kept the list is the one that is turned
off, and ten minutes after the last one kept it otherwise: with several
workers, another may still have it on. `mode: dry_run` empties the list as
well.

Do the same before you name a list at another CDN, of another account,
service, region or scope, and before you go back to 0.54.0 or older, which does not start
with `mode: on`. Any other list can be named at any time: tempeh empties the old
one. At AWS WAF the key's policy has to name the old set too until then.

Delete a Fastly service only after that. A service its token does not see looks
to tempeh just like a deleted one, so tempeh goes on naming its list.

If tempeh is gone and its entries are not, delete the rule, then the list or the
IP sets. Do not fill them with addresses of your own: a tempeh that comes back
takes them for its own.

## Settings

| Key | Default | |
| --- | --- | --- |
| `mode` | `off` | `dry_run` reads the list and shows what it would hold; `on` keeps it so |
| `cloudflare` | | `account_id`, `list_id`, `token_file` |
| `fastly` | | `service_id`, `acl_id`, `token_file` |
| `aws_waf` | | `ipv4_set`, `ipv6_set` (may be left out), `credentials_file`; one of the three CDNs, not several |
| `sources` | all four | `manual`: made by a person, a confirmed proposal too; `mcp`: by an MCP client itself; `offender`: [repeat offenders](how-a-decision-is-made.md#repeat-offenders); `canary`: the [agent canary](ai-bots-and-agents.md#the-agent-canary) |
| `min_ttl` | `30m` | shorter bans stay here; 1m to 720h |
| `max_entries` | by the CDN | `5000` at Cloudflare, whose Free plan takes 10,000 in all; `1000` at Fastly, as many as an ACL has room for; `5000` at AWS WAF, where each IP set takes 10,000; 1 to 50000 |
| `max_adds_per_hour` | `500` | 1 to 5000; the last tenth is kept for bans a person made |
| `never` | | addresses and ranges that are never handed on |
| `resync` | `15m` | how often the list is read; 5m to 24h, with `mode: on` at most 1h |

`mode: on` needs `state.bans_file` or `cluster.redis`: tempeh writes down
there which entries are its own. If neither was set when tempeh started, a
reload is not enough: it stays a dry run until the next start. With Redis set `state.bans_file` too, or
they stay on the list should Redis lose its data.

A list that cannot be used is read again after 5 minutes, or when
the CDN asks for it, at most an hour later. The worker that finds it so
says why in its log, once until the list is right again.

The state is in `GET /v1/edge-push`, `/v1/status` and the
[metrics](reporting-and-grafana.md#prometheus-and-grafana)
`tempeh_edge_push_*`. The one to watch is `tempeh_edge_push_overdue`: the
entries that should have been gone for ten minutes.

## With pseudonymized addresses

`privacy.addresses: pseudonymize` and `edge_push` go together. A ban
always keeps its address, as blocking needs it. With `mode: on` the banned
addresses go to the CDN, with the ban's id and its end, never with its
reason, and to AWS WAF the addresses alone; in a dry run none leaves tempeh. When the list holds an entry tempeh
did not make, tempeh then does not say which.
