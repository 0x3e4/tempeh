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
```

The host needs a certificate the nodes trust, on tempeh or on the proxy in
front of it, and may be the name of a site: only
`/.tempeh/rules/v1/release.json` on it is taken. `state.bans_file` must be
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
- **The address.** Only `https://`, no redirect, no loopback or cloud
  metadata, 8 MB at most.

- **The token.** One of a [hub](#sharing-rules-between-your-own-tempehs)
  is sent only to the address it came with. The hub answers over https
  only, and tells anyone without a token nothing but that one is needed.

When a look fails, the rules there stay as they are, the page says why, and
tempeh tries again after 15 minutes at the latest.

The source sees the address your tempeh asks from, and `tempeh` as the
user agent. Nothing about your setup or your visitors is sent.

With several workers one looks for all, through the directory they share or
[Redis](several-hosts-redis.md#what-redis-shares). An answer given on one
holds on every one.

---
