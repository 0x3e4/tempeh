# Backup and restore

A rule set tuned for weeks, routes for a dozen hosts, thresholds per site:
one wrong change, by hand or on the dashboard, and it is gone. tempeh keeps
snapshots of the setup, sets each against what runs now, and puts back the
parts that should be as they were, one section at a time.

```sh
tempeh ctl backup create "before the move"
tempeh ctl backup ls
tempeh ctl backup show 20261202T101500Z-manual
tempeh ctl backup restore 20261202T101500Z-manual routes thresholds policies/
```

## What a snapshot holds

| | |
|---|---|
| `tempeh.yaml` | the whole file, as it was written: comments, order, layout |
| `policies/` | the CEL rules added on the dashboard or through the API (`policies_dir`) |
| `sigma/` | the Sigma rules uploaded (`sigma.custom_dir`) |

A snapshot is one archive, `<id>.tar.gz` in `backup.dir`: a manifest
first, with the SHA-256 of each file, then the files. tempeh reads it
back only whole and as the manifest says, so a snapshot cut short or
changed on disk is refused, not half restored.

What builds up again by itself is no part of it: bans, repeat offenders,
rule hits, learned traffic. Nor is which entries [at the
CDN](blocking-at-the-cdn.md#turning-it-off) are tempeh's: before a move to a
new server without the data directory, set `edge_push.mode: off` and wait
until the list is empty. A bypass, a waiting room, a server drained,
a shared link: they end by themselves, and one brought back would be
wrong. A rule file tempeh wrote is `<id>.yml` holding the one rule
`<id>`; any other file in the directories was put there by hand, is left
out, and a restore leaves it alone.

Secrets never go into a snapshot made here. Those set on the dashboard
(the Apprise server, service keys) live in `secrets.json` or Redis, and
the tokens and the challenge key in their own files; only an
[export](#export-and-import) carries them, sealed. A secret written
inline in tempeh.yaml (an OIDC `client_secret`, a URL with a password)
is in the file, and so in the snapshot and its export: the archives are
mode 0640, as the file is. Keep such secrets in files or the environment
(`client_secret_file`, `TEMPEH_OIDC_CLIENT_SECRET`), or on the dashboard.

## When snapshots are made

| Kind | Made | Kept |
| --- | --- | --- |
| `manual` | by hand: `tempeh ctl backup create [name]` | until removed |
| `imported` | from an export: `tempeh ctl backup import <file>` | until removed |
| `daily` | once a day, when the setup changed since the newest snapshot | the newest `backup.keep` |
| `before-restore` | by every restore, of what was there before it | the newest `backup.keep` |

The daily one is looked for a minute after the start and then every hour.
A day nothing changed makes none. Several workers on one data directory
make it once: the directory is locked while a snapshot is made.

```yaml
backup:
  dir: ""      # default: backups next to state.bans_file
  daily: true
  keep: 14     # of each automatic kind
```

`daily` is taken up on reload; `dir` and `keep` at the next start.

## Looking at one

`tempeh ctl backup show <id>` sets each section of the snapshot against
the setup now. A section is a top-level setting of tempeh.yaml (`hosts`,
`routes`, `thresholds`, `pages` ...), or one of the rule directories.

```text
snapshot 20261202T101500Z-manual (manual), made 2026-12-02 11:15:00 by ops@example.com with tempeh 0.38.0
name: before the move

upstream                 same
hosts                    changed
routes                   same
thresholds               added
events                   same, a setting of this machine: not restored
policies/                changed

== hosts (changed)
@@ line 1
 # the shop, and only the shop
-hosts: [shop.example.com, blog.example.com]
+hosts: [shop.example.com]
```

| State | A restore of it |
| --- | --- |
| same | does nothing |
| changed | puts it back as the snapshot has it |
| added | puts it in: the snapshot has it, the file not |
| removed | takes it out: the file has it, the snapshot not |

The diff shows what changes, `-` what is there now and `+` what comes
back. Where a secret may stand it shows `…`: the value of a key that names
one (`client_secret`, a token, a key, a password) or is a header's, all
that is under it, and the user, password and query of a URL. A section
whose only change is such a value says so. The rules' sections show each
file whole; the dashboard shows rules whole too.

`show` ends with the command that restores on what it showed:

```text
to restore on what this showed: tempeh ctl backup restore 20261202T101500Z-manual -at 3f9a0c21b7d4e851 <section>...|all
```

With `-at`, a restore is refused when anything changed since, a comment
too. Without it, ctl reads the setup again as it runs and puts back what
differs then.

A tempeh.yaml tempeh does not edit (aliases, `?` keys) cannot be set
against a snapshot's: `show` says why, and the rules' sections still can
be.

## Putting sections back

```sh
tempeh ctl backup restore <id> hosts routes     # those sections
tempeh ctl backup restore <id> all              # every section that differs
```

`all` leaves out what may not be put back, and names it.

A restore checks everything before it writes anything:

- **tempeh.yaml** with the sections put back is loaded as tempeh would load
  it, and refused if it would not start.
- **Each rule** compiles, and holds the one rule its file name says
  (`<id>.yml`). An id another rule file already has is refused.
- **On what was looked at.** ctl sends the version of each section as it
  read it, and with `-at` the setup as `show` saw it. A section someone
  changed since is refused, not overwritten: look again.

Then what runs now is kept as a `before-restore` snapshot, so a restore
is undone by restoring that one. The sections go into tempeh.yaml as the
snapshot wrote them, comments included, through the same writer as every
change made on the dashboard: under its lock, with the version before in
`config-history/`, passed on to the [workers on other
hosts](several-hosts-redis.md). The rule files are written, or taken out,
and passed on the same way. tempeh reloads once, at the end.

A rule put back that was gone comes in shadow, as a rule added does,
whatever mode it had then: look at what it would do before it acts
([When a rule in shadow is ready](running-it-for-real.md#when-a-rule-in-shadow-is-ready)).
A rule taken out loses its mode and its hits. The comment lines above the
first setting are the file's own and stay.

The [audit log](reporting-and-grafana.md#audit-log) has each restore:
the snapshot, the sections, the `before_snapshot`, and what changed in
the file (`config_diff`, redacted as for every change).

> [!NOTE]
> Settings of the machine stay as they are, whatever the snapshot holds:
> `listen`, `tls`, `admin`, `cluster`, `state`, `events`, `audit`,
> `logging`, `kernel`, `geoip`, `backup`, `policies`, `policies_dir`, and
> `write_config`. They name ports, certificates and paths of this host,
> which a snapshot made elsewhere or long ago gets wrong. `upstream` and
> `upstream_allow` stay too: only the file sends past the
> [route guard](routes-and-backends.md#routes-and-backends). Change them
> in the file.

Some sections hold such a setting among others: `dashboard` (`listen`,
`docs_dir`, `mcp.listen`), `sigma` (`paths`, `custom_dir`, `sync.dir`),
`rule_sources.dir`, `feeds.dir`, `integrations.dir`, `challenge.key_file` and
`stats.history_dir`. So does every key named `dir` or `file`, or ending
in `_dir` or `_file`, wherever it stands (`dashboard.oidc.client_secret_file`,
a CA file of an integration). Where the snapshot has another value there,
the section is not put back, and `show` says which: set it in the file to
what the snapshot has first, or change the section by hand. The diff
shows such a path as it is, a secret's file too: a path is no secret.

A restore puts back no more than the dashboard and the API could set,
or what the file already has. So `show` also refuses:

| Section | Refused when the snapshot has |
| --- | --- |
| `routes`, `backends` | one off the guard (no `guarded: true`) whose addresses, health check, Host or SNI the file has no such one off the guard for |
| `openapi` | a document fetched from a URL (`spec: https://...`) the file does not name |
| `challenge` | other `private_tokens` (the issuers whose tokens clear a challenge) |
| `pages` | another `logo`, the page's or a host's (a file read) |
| `bots` | other `ranges` (where the crawlers' ranges are fetched from and kept) |
| `labyrinth` | another `corpus` (a file read) |
| `sigma` | another `sync` (where the rules are fetched from) |

Some sections only the file sets, whole: `dashboard` (who signs in, and
as what), `trusted_proxies`, `proxy_proof`, `proxy_lists` and
`ja4_header` (who names the client and its fingerprint, and where its
CDN lists are kept), `origin_lock` (which hosts are reached only through
the CDN), `edge_push` (which list at the CDN is tempeh's), and `upstream_health`, `upstream_sni_from_host` and `upstream_tls_verify`
(how the default upstream is reached). The dashboard and the API change
none of them, and a restore of one that differs is refused.

A snapshot is not signed. One taken in from elsewhere is as good as
who made it, and these guards keep it from reaching where only the file
may: this machine's files, its loopback and the cloud's metadata.

A restore of tempeh.yaml needs the file to be writable
([write_config](changing-things-from-the-dashboard.md#written-into-tempehyaml)).
Where it is not, the rules' sections can still be put back, and `show`
says why the file cannot be.

## On the dashboard

*system* → *backups* is the same for admins, with `dashboard.actions`
on. It lists the snapshots kept, newest first, and makes one by name.
*look* opens one against the setup now: a row and a box for each section
that differs, those the same in a line under them, each diff folded
under its section.

Tick what should be as it was and *restore*. The page sends the versions
it showed, so a section changed since is refused and the snapshot shown
again. The secrets of an imported snapshot ask for their passphrase
once ticked.

A restore of what decides where the dashboard's own host goes (`hosts`,
`routes`, `backends`, the `upstream_...` settings) asks for that host
typed, as the [route editor](routes-and-backends.md#routes-and-backends) does.
The page then confirms the restore through the new route. If it cannot
within a minute, the restored settings of tempeh.yaml go back as they
were; rules and secrets put back stay. Through the admin API and ctl,
whoever runs it decides, and nothing is asked.

*export* saves the archive as kept; with a passphrase the secrets go in,
sealed. *take it in* takes an export from a file and opens it.

## Export and import

A snapshot kept on the host goes with the host. An export takes it
elsewhere: to keep it off the machine, or to set up another tempeh as
this one.

```sh
tempeh ctl backup export 20261202T101500Z-manual -o tempeh-before-the-move.tar.gz
TEMPEH_BACKUP_PASSPHRASE=... tempeh ctl backup export 20261202T101500Z-manual -secrets
tempeh ctl backup import tempeh-before-the-move.tar.gz
```

An export is the snapshot's archive as it is kept, written to a file
that is not there yet (mode 0600). An import reads it whole, checks it as
every snapshot is checked, and keeps it as an `imported` snapshot with
its name and where it came from (`from`: the id, the worker and the
version of tempeh that made it). It restores as any other.

#### With the secrets

`-secrets` seals into the export what no snapshot holds: the secrets set
on the dashboard (the Apprise server, its destinations and key, the
services' keys, the lists' links with a token, the key and the tokens of
[shared rules](subscribing-to-rules.md#tokens-and-the-key)), the nodes of the rule hub, and the [API
tokens](reporting-and-grafana.md#tokens-with-a-role), as they are when
the export is made. Of a token only its hash is kept, as tempeh keeps
it.

| | |
|---|---|
| Passphrase | from `-passphrase-file` (its first line) or `TEMPEH_BACKUP_PASSPHRASE`, never an argument; 12 characters at least |
| Key | scrypt (N=2^17, r=8, p=1: 128 MiB and a fraction of a second) |
| Seal | AES-256-GCM, bound to the setup the archive holds, the snapshot sealed with and the time: moved into an archive of another setup they do not open |

An imported snapshot keeps them sealed, as `secrets.enc`: `show` lists
them as the section `secrets`, sealed, with the snapshot and the time
they were sealed with. An archive has no signature, and whoever may write
it may rebuild it: until the passphrase opens them, that is what the
archive says; once open, it is checked. A restore puts them back only
when it names them, with the passphrase, and never as part of `all`:

```sh
tempeh ctl backup restore 20261203T080000Z-imported -passphrase-file pass.txt secrets
```

Each secret and token is checked before anything is written: a name a
secret may have, a token as tempeh makes them, and room for all of them
here (a restore while Redis has not answered yet waits for it). Then they
are set, each table at once, over the one of the same name or id; those
set here that the export does not hold stay. A secret set over is gone: the `before-restore` snapshot
holds no secrets, so export what runs now with `-secrets` first when its
secrets matter. The audit log names what was set, never a value.

The challenge key, the admin and read tokens and the privacy key are not
in it: they belong to the host and its deployment (files, the
environment). A visitor who passed a challenge on the old host passes
one again.

## Snapshots and config-history

They do different jobs. `config-history/` keeps the file as it was before
each change the dashboard made, the newest 50: a route's editor brings a
route back from there (`tempeh ctl routes versions`). A snapshot holds the
whole setup at one moment, rules included, made on purpose or once a day,
and kept as long as you want it.

## Admin API

| Call | What |
| --- | --- |
| `GET /v1/backups` | the snapshots, newest first |
| `POST /v1/backups` | make one: `{"name": "..."}` |
| `GET /v1/backups/{id}` | one, its sections against the setup now |
| `POST /v1/backups/{id}/restore` | `{"sections": ["hosts"], "expect": {"hosts": "<version>"}, "at": "<at>"}`; `"passphrase"` with `secrets` |
| `GET /v1/backups/{id}/export` | the archive, as kept (`application/gzip`) |
| `POST /v1/backups/{id}/export` | the archive with the secrets sealed: `{"passphrase": "..."}`; without one, as kept (the dashboard exports so) |
| `POST /v1/backups/import` | the archive as the body; answers the new snapshot |
| `DELETE /v1/backups/{id}` | remove one |

All of them need the admin token, and the exports go into the audit
log: a snapshot holds the whole configuration.
