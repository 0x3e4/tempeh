# Subscribing to rules

New rules used to come with a new image. With a subscription tempeh takes
them by itself: a source publishes its [policy rules](policies-cel.md#policies-cel)
as one signed file, and tempeh looks at it every few hours. It is off
until you name a source.

Turn on tempeh's own rules under *Rules*, *Subscribed rules*, or in the
file:

```yaml
rule_sources:
  sources:
    - preset: tempeh
```

`tempeh ctl rule-sources add tempeh` does the same. The rules come from
[`rules/release.json`](../rules/release.json) of tempeh's repository on
GitHub, and the key that signs them is built in.

## What a subscription may change

By default nothing it brings decides about a visitor before you said so.

| The source | tempeh |
| --- | --- |
| adds a rule | runs it in shadow; you enforce it as any other |
| changes a rule in shadow, or one you turned off | takes the new version, in the same mode |
| changes a rule you enforce | keeps your version in force and runs the new one in shadow beside it, as `<id>@next`, until you take it |
| removes a rule you enforce | keeps it until you take it out |
| removes one you do not enforce | removes it |

The changes that wait stand on the *Rules* page, line by line, with what
the new version would have done this week. *keep mine* leaves the rule as it
is until the source changes it again. On the command line:

```sh
tempeh ctl rule-sources                     # what is subscribed to, and what waits
tempeh ctl rule-sources diff <rule-id>
tempeh ctl rule-sources take <rule-id>      # or: keep
```

A new title or description needs no answer and is taken at once. The alert
[`rule_source`](alerts-apprise.md#what-is-sent) says what a source brought.

With `trust: full` the rules run as published, at once, and nothing waits.
That suits a source of your own, such as [another tempeh](#sharing-rules-between-your-own-tempehs).

## tempeh's own rules

The image has a copy of them, in `policies/`. While you are subscribed, the
source's rules stand in for that copy under the same ids, so your modes,
exceptions and hits stay. What was enforced before stays enforced.

A policy file you edited is yours: tempeh leaves it alone, its rules win
over the source's, and the page lists them. The same holds for a file newer
than the source. A pack you leave out runs as the image has it.

Turn the subscription off, and the image's copy runs again.

## Rules from the community

Rules others wrote for an application or an attack tempeh's own do not
cover, such as WordPress. They come from
[`rules/community/`](../rules/community) of the same repository. A person
reads each one before it is signed.

```yaml
rule_sources:
  sources:
    - preset: community
      packs: [wordpress]       # none named: all, those to come too
```

Or turn it on under *Subscribed rules*, or with `tempeh ctl rule-sources
add community`. *packs* says what each is for, so keep those you have a use
for.

They stay other people's rules. Their ids start with `community.`, new ones
start in shadow, changes to enforced ones wait, and `trust: full` is
refused. None of them can let a request through or lower the score, and none
asks for a report to AbuseIPDB. Your own [`reports.abuseipdb.rules`](sigma-rules.md#reports-to-abuseipdb)
count for them too once enforced, by tag as well: `tag:exploit` there fits
theirs.

### Giving one of yours

*pass on* beside a rule of your own, then *everyone, through GitHub*, shows
it as a finished file, checked as the pull request will be. The button opens
GitHub with that file, and you propose it there with your account.

```sh
tempeh ctl contribute cart     # the file, and the address that opens it at GitHub
```

tempeh sends nothing by itself. A rule that names a host, an address or a
secret of this tempeh gets no such button, with the same limits as [one sent
to a hub](#rules-from-the-nodes). Other names in it, comments included, are
listed: read it before you publish it.

What is taken and what is not stands in
[CONTRIBUTING.md](../CONTRIBUTING.md).

## Sharing rules between your own tempehs

One tempeh can be the source of your others, its nodes: rules you write on
it reach them within minutes. Nobody else sees them, as each node has a
token of its own.

On the one that shares, under *Rules*, *Rules you share*: name the host the
others reach it at, then make a connection code for each of them. On a
node, paste its code under *Subscribed rules*, *subscribe to another
source*. The same on the command line:

```sh
tempeh ctl rule-hub on -host rules.example.com
tempeh ctl rule-hub add office                       # prints the code, once
tempeh ctl rule-sources add hub -join CODE           # on the other one; -join - reads it from stdin
```

```yaml
rule_hub:
  host: rules.example.com      # its name, with a port where it is not 443
  name: hub                    # what a node calls the source
  packs: [shop, added]         # none named: all, those to come too
  inbox: true                  # take rules from the nodes; default false
```

The host needs a certificate the nodes trust, on tempeh or on the proxy in
front of it, and may be the name of a site: only two paths under
`/.tempeh/rules/v1/` on it are taken. `state.bans_file` must be
set, as the key and the nodes are kept next to it.

### What is shared

| | |
| --- | --- |
| **Your policy files** | a pack each, named after the file |
| **Rules added on the dashboard or through the API** | together, as the pack `added` |
| **The mode of each rule** | as it runs on the hub: put one in shadow there, and a node that trusts the hub in full has it in shadow too |
| **Not shared** | the packs every tempeh has (also when you edited them), rules the hub is subscribed to itself, Sigma rules, exceptions and thresholds |

What goes out is what the hub has loaded, so an edit by hand waits for the
hub's own reload. While a policy file does not load, the nodes keep the
last release and the page says why.

A rule goes out as written, comments included. One that names an address
list or a service (`client.feeds`, `client.lookups`) needs it on the node
too.

A node treats the hub as [any source](#what-a-subscription-may-change): new
rules start in shadow, and changes to enforced ones wait. Tick *its rules
run as published, at once* (`-trust full`) to steer the nodes from the hub
alone. Their ids start with the source's name: `cart` runs as `hub.cart`.

### Rules from the nodes

An attack is often seen on one site first. A node can send a rule of its
own up to the hub, where it waits until an admin takes it. Then it is a
rule added on the hub like any, and reaches the others.

Turn it on at the hub: *take rules they send* under *Rules you share*,
`ctl rule-hub on -host … -inbox`, or `inbox: true`. On the node, *pass on*
beside a rule shows what goes out, then sends it:

```sh
tempeh ctl rule-sources send hub cart                       # shows it, sends nothing
tempeh ctl rule-sources send hub cart -note "seen on Sunday" -yes
```

| Sent | Not sent |
| --- | --- |
| the rule as its file has it, comments included | its hits, its exceptions, the mode it runs in here |
| your note | anything about your visitors or your setup |

A rule is not sent when it, or the note, names something of the node's own:
a host it serves or another name of that domain, a host or address in its
settings, or one of its secrets. Other hosts and addresses in it are listed
for you to look at. Read the rule all the same: names without a dot (`app`),
and those written as a pattern (`shop\.example\.(com|net)`), are not found.

At the hub an admin sees the rule, or what it changes of the one there, and
which node sent it. Rules that let requests through, lower the score or
report clients say so and ask twice.

```sh
tempeh ctl rule-hub                                         # with those that wait
tempeh ctl rule-hub show cart                               # ends with this version's ID
tempeh ctl rule-hub take 54443d897eedcaea                   # or: reject … -note "too wide"
```

A new rule starts in shadow. One that replaces an added rule keeps that
one's mode, so look at the change first; `-mode shadow` tries it out. A rule
from a policy file on the hub cannot be replaced from outside.

The node hears of the answer with its next look. While its own rule is
enforced, the hub's copy stands back, so nothing counts twice. Delete yours
to follow the hub's: without `trust: full` that one starts in shadow.

Write comments with `#`, above the condition: a rule with `//` in it is not
taken, as YAML can fold what follows into the comment.

Ten rules of a node can wait at once, 16 KB each and 32 levels deep. A new
version takes the place of the one that waits. Take a node's token back, and
what it sent goes too. The alert is
[`rule_source`](alerts-apprise.md#what-is-sent).

### Tokens and the key

*Take back* (`ctl rule-hub rm office`) ends a node's access at once. It
keeps the rules it has. A new code for a node that is connected goes into
the same field, or `ctl rule-sources rejoin hub CODE`.

The hub shows when each node last asked and whether it has the current
rules. It stores a hash of the token, never the token, and no address of a
node.

The hub signs with a key made on first use and kept with the secrets
(`secrets.json`, or Redis). A node takes nothing signed with another, so
keep the key with an [export with secrets](backup-and-restore.md#with-the-secrets):
it carries the nodes too. With the key lost, every node needs a new code,
added after the old source is removed.

A source in tempeh.yaml alone, without the dashboard, reads its token from
a file:

```yaml
rule_sources:
  sources:
    - name: hub
      url: https://rules.example.com/.tempeh/rules/v1/release.json
      key: "ed25519:..."
      token_file: /run/secrets/rule_hub_token
      every: 5m                # in place of rule_sources.every; at least 1m
```

## Other sources

A source of your own, or of someone you trust, needs a name, its address
and the publisher's key:

```yaml
rule_sources:
  every: 6h                    # at least 10m; 0s: only when asked
  dir: /data/rule-sources      # default: next to state.bans_file
  sources:
    - preset: tempeh
      packs: [default, exploits]   # none named: all of them
    - name: team
      url: https://rules.example.com/release.json
      key: "ed25519:..."
      trust: review            # the default, or full
```

Their rules carry the source's name: `probe` from `team` runs as
`team.probe` and cannot take the place of another rule.

Unless you trust the source in full, some of its rules are not taken: those
that let requests through (`action: allow`), lower the score, or
[report](sigma-rules.md#reports-to-abuseipdb) clients in your name. So is a
rule with a setting your version of tempeh does not know, whatever the
trust. The page and `ctl rule-sources` say which and why.

## Publishing rules

Any web server with https can be a source. Make a key once, and keep it off
the server:

```sh
tempeh rules keygen -o rules.key            # prints the public key subscribers need
tempeh rules sign -key rules.key -name team -o release.json policies/
```

Each policy file becomes a pack, named after the file. `sign` refuses rules
that do not load. Run it again after a change: it reads the file it wrote
before and gives the new one the next number, so keep that file. Then copy
it to the web server.

```sh
tempeh rules verify -key "ed25519:..." release.json     # what is in it, and who signed it
```

To move to another key, sign with both (`-key old.key -key new.key`) until
every subscriber has the new one.

## What is checked

- **The signature.** Only a file signed with the source's key is read. Who
  controls the web server or the way to it can hold rules back, but not
  change them.
- **The number.** A file older than the last one is refused, and so is a
  different one with the same number.
- **The name.** tempeh's own rules and the community's are signed with one
  key, so each is taken only under its own name.
- **The address.** Only `https://`, no redirect, no loopback or cloud
  metadata, 8 MB at most.

- **The token.** One of a [hub](#sharing-rules-between-your-own-tempehs)
  is sent only to the address it came with. The hub answers over https
  only, and tells anyone without a token nothing but that one is needed.

When a look fails, the rules there stay as they are, the page says why, and
tempeh tries again after 15 minutes at the latest.

The source sees the address your tempeh asks from, and `tempeh` as the
user agent. Nothing about your setup or your visitors is sent, and a rule
of yours only when you [send it to your hub](#rules-from-the-nodes).

With several workers one looks for all, through the directory they share or
[Redis](several-hosts-redis.md#what-redis-shares). An answer given on one
holds on every one.

---
