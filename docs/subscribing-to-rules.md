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
That suits a source of your own.

## tempeh's own rules

The image has a copy of them, in `policies/`. While you are subscribed, the
source's rules stand in for that copy under the same ids, so your modes,
exceptions and hits stay. What was enforced before stays enforced.

A policy file you edited is yours: tempeh leaves it alone, its rules win
over the source's, and the page lists them. The same holds for a file newer
than the source. A pack you leave out runs as the image has it.

Turn the subscription off, and the image's copy runs again.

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

When a look fails, the rules there stay as they are, the page says why, and
tempeh tries again after 15 minutes at the latest.

The source sees the address your tempeh asks from, and `tempeh` as the
user agent. Nothing about your setup or your visitors is sent.

With several workers one looks for all, through the directory they share or
[Redis](several-hosts-redis.md#what-redis-shares). An answer given on one
holds on every one.

---
