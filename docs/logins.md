# Logins

Credential stuffing looks harmless one request at a time: valid forms,
different addresses, a password that is merely wrong. tempeh watches the
login itself:

```yaml
login:
  window: 10m
  long_window: 24h                # each swarm over a day as well; 0s: off
  endpoints:
    - path: /api/auth/login
      host: id.example.com
      account: email              # the field: "user.email" when nested
      failure_status: [401, 403]
      concurrency: 20             # logins at the upstream at once
    - path: /realms/main/login-actions/authenticate
      host: sso.example.com
      idp: keycloak               # its account field and how it answers a failed login
```

## What rules see of a login

Rules see the counts as `login.*` before the upstream hashes a password,
this attempt included:

| Variable | What it counts over the window |
|---|---|
| `login.attempt`, `login.endpoint` | this is a login, and where |
| `login.account_missing` | the endpoint names an account field and this request has none |
| `login.account_ambiguous` | it names the account twice, or only in the query beside a body: shaped to hide which one the app takes |
| `login.client_attempts`, `_failures`, `_accounts` | this client's tries, failures and distinct accounts |
| `login.account_failures`, `_clients` | this account's failures and distinct clients |
| `login.swarm_failures`, `_accounts` | the same for clients that look alike, however many addresses they rotate through |
| `login.swarm_long_attempts`, `_failures`, `_accounts`, `_failure_percent` | the swarm over `long_window`, a day: [slow swarms](#slow-swarms) |
| `login.global_attempts`, `_failures`, `_failure_percent` | everything at this endpoint |

`policies/default.yaml` has rules for these, in shadow. No signal is proof
by itself, and offices and mobile networks share addresses, so they add up
or ask for a challenge. Watch them, then enforce them under *Rules*.

**Accounts are pseudonyms:** an HMAC with `login.key` next to
`state.bans_file`. The name is not kept, in memory or in the event log, and
the password is never looked at. **Nobody is locked out for good:** counts
fade with the window.

## Slow swarms

A stuffer that tries three accounts every ten minutes stays under every
count of the window, and in a day it has tried 400. So tempeh counts each
swarm over `long_window` as well, 24 hours unless you set it. The rule
`login-swarm-slow`, in shadow, challenges a swarm that tried 20 accounts in
that time, failed 50 times, and failed in at least 80% of its logins:

```yaml
when: >
  login.attempt && login.swarm_long_accounts >= 20
  && login.swarm_long_failures >= 50 && login.swarm_long_failure_percent >= 80
```

The failure share is what keeps people out of it. Everyone on the same
browser is one swarm, so a busy login page sees hundreds of its accounts in
a day, but most of their logins succeed. A list of stolen passwords mostly
fails. A stuffer that copies a common browser down to its TLS hides among
its users, and the share it adds is diluted by theirs: the
[anomalies](anomalies.md#in-rules) see such a wave by its volume.

The long window counts in hourly buckets, so a wave leaves it within an
hour of being a day old. A restart counts the day back from the event logs.

| Long window for | Why not |
| --- | --- |
| an account | Anyone who knows a name could keep its owner's logins suspicious for a day. |
| a client | An office or a mobile network shares one address, and a day adds up its people. |

`long_window` is at most `168h`, and one no longer than `window` is off.
The swarm needs `swarms.enabled`, which is on by default.

## What a failed login is

By default a `401` or `403` (`failure_status`). Apps and identity providers
that answer a wrong password as they answer a right one need another sign,
and the four combine:

| Key | A login failed when |
|---|---|
| `failure_status` | its status is one of these (default `[401, 403]`) |
| `success_status` | its status is not one of these, and below 500 and not 429: a server error says nothing about the password |
| `failure_location` | a redirect's `Location` holds this text, as `/login?error` does |
| `failure_body` | the first 64 KiB of the answer hold this text (gzip and deflate are unpacked) |

For `failure_body` tempeh asks the upstream for an uncompressed answer, so a
client asking for Brotli can't hide its failures, and hands the answer on
whole. Only that endpoint's answers are read. A login tempeh refuses itself
counts by its status alone.

## Identity providers

`idp:` fills in an identity provider's account field and failed answer,
unless you set them. The path stays yours, as it names your realm or flow:

| `idp` | Path, for example | Account | A login failed when |
|---|---|---|---|
| `keycloak` | `/realms/<realm>/login-actions/authenticate` | `username` | the form comes back with `id="input-error"` |
| `authentik` | `/api/v3/flows/executor/<flow>` | `uid_field` | the answer carries `"response_errors"` |
| `adfs` | `/adfs/ls` | `UserName` | it is not a `302` |

They follow the stock login pages. A theme of your own, or a second factor
that answers in between, may differ: try one wrong password and look at the
trace (`tempeh ctl why <id>` or the dashboard says `login: …, failed`).

- Keycloak's password grant at its token endpoint answers `401` and needs no
  preset.
- Authentik asks for the password in a stage of its own unless the
  identification stage has a password field; only then does that request
  carry the account.

> [!NOTE]
> Entra ID, Okta and Google sign people in on their own servers, which
> tempeh never sees: they guard those themselves. What tempeh can watch is a
> login of your own: AD FS, Keycloak, Authentik, or an app's.

## How tempeh finds the account

The account is read as leniently as apps read it, or a client could hide it
from tempeh and still log in. tempeh reads form, multipart and JSON bodies up
to `limits.buffer_body`, gzip and deflate included, and the query.

- Form pairs split at `&` and `;`, and field names match without case.
- A field given twice counts as each of its values, so a decoy beside the
  real name doesn't hide it (`login.account_ambiguous`, rule
  `login-ambiguous-account`).
- A login counts for up to eight names. Beyond that the first and the last
  values are kept, which are the ones apps take (Go and Flask the first, PHP,
  Rails and Django the last), so more decoys can't push the real name out.
- A login where none of that finds the account sets `login.account_missing`
  (rule `login-no-account`, in shadow).

Paths match like lenient routers: `/Login`, `/login/` and
`/login;jsessionid=1` are `/login`. Set [`hosts`](behind-your-reverse-proxy.md#behind-your-reverse-proxy)
too, so the same path under another name can't reach the app unseen.

## Load, workers and history

- **`concurrency`** bounds the logins at the upstream, because each costs a
  password hash. Those over it get 429, so a flood can't take the server
  down.
- **Several workers** count each other's logins from the event logs.
- **Longer than the window:** the stats count each endpoint's tries, failed
  tries and the accounts of the failed ones (pseudonyms), per minute for
  `stats.retention` and per day after that. The dashboard's *Logins* panel
  shows them for its window (an hour, a day, all days), next to the accounts
  of the last `window`, which the rules judge by. `/v1/stats` has them as
  `logins`, `login_failures` and `login_accounts`.

**On the dashboard,** each endpoint in the *Logins* panel says how it is
set up under its figures (*Set up as:*), and *No logins here* when it had
none in the window: its method, the identity provider it follows,
the field that names the account, what tells a failed login, and how many
of its `concurrency` places are taken now. The endpoint and its tries open
its logins on the decisions page, the failed count only the failed ones,
and each of the most failed accounts its own failures. They are queries
you can change: `login:"/login" AND login_failed:true`,
`login_account:<pseudonym>`. Log shipping sends `login` and
`login_failed`, so the search finds them in older decisions too.

---

