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
| `login.swarm_attempts`, `_failures`, `_accounts`, `_failure_percent` | the same for clients that look alike, however many addresses they rotate through |
| `login.swarm_long_attempts`, `_failures`, `_accounts`, `_failure_percent` | the swarm over `long_window`, a day: [slow swarms](#slow-swarms) |
| `login.global_attempts`, `_failures`, `_failure_percent` | everything at this endpoint |

A `_failure_percent` is the share of the logins the upstream answered that
failed. A login tempeh answers itself (a rule refused it, attack mode
challenged it, the waiting room queued it) counts as an attempt, but neither
fails nor gets in. So a rule that refuses a swarm on its share keeps
refusing it: the logins it refuses don't lower the share it acts on.

`policies/default.yaml` has rules for these, in shadow. No signal is proof
by itself, and offices and mobile networks share addresses, so they add up
or ask for a challenge. Watch them, then enforce them under *Rules*.

People on the same browser are one swarm, so a busy login page sees ten of
their accounts in a few minutes. The rule `login-swarm` takes that and
more: five failures, and at least half of the swarm's logins failing.
Their logins mostly succeed; a list of stolen passwords mostly fails.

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

## Sessions after the login

A stuffer that gets in rarely stops at the login. It hands the account to
a harvester, a second script that reads the profile, the orders and the
payment details while logged in. Those requests look like any logged-in
user's, one at a time. tempeh saw the login, so it follows the session the
login started:

```yaml
login:
  sessions:
    enabled: true          # the default, with login endpoints
    ttl: 24h               # how long a session is followed, at most 168h
    paths:                 # answers that start a session without a login form
      - path: /oauth2/callback
        host: app.example.com
```

When a login succeeds, the cookies its answer sets are its session. A
request that carries one later gets `session.*`:

| Variable | What it says |
|---|---|
| `session.known` | the request carries the cookie of a session a good login started |
| `session.via` | `login`, or `callback` for one of `paths` |
| `session.age` | seconds since the login |
| `session.device_changed` | another User-Agent or TLS fingerprint than the login's |
| `session.client_changed` | another address (IPv6: another /64) than the login's |
| `session.client_accounts` | the accounts whose sessions this address used over `window` (a session without an account counts as one, so does one a login started that named several accounts or hid which) |
| `session.swarm_accounts` | the same for this request's swarm |
| `session.login_failure_percent` | the share of failed logins in the swarm that logged in, of those the upstream answered |
| `session.login_unusual` | what was new about the place of the login that started it ([Unusual logins](#unusual-logins)) |

Three rules use them, in shadow. `session-moved` scores a session used
from another device *and* another address: a cookie handed from the
stuffer to the harvester, or stolen. `session-many-accounts` scores one
address using ten accounts' sessions, more than a carrier's NAT puts
behind one address in ten minutes. `session-harvest` challenges a
swarm using ten accounts' sessions whose logins mostly failed. A browser
swarm uses many accounts too, but its people's logins succeed. A stuffer
that copies a common browser down to its TLS fingerprint can push that
browser's failure share up, and its people's sessions then get the
challenge while the wave lasts, as with `login-swarm-slow`: watch it in
shadow before you enforce it. With
`session.age`, a rule can also catch a harvester that reads the account
seconds after the login.

**What is a session cookie.** Every cookie of at least 16 characters the
login's answer sets, up to four, `HttpOnly` ones first: a session cookie
is one, a CSRF token that scripts read is not. A setting such as
`lang=en` is too short. Some cookies are the same for many clients: a
consent cookie, a load balancer's, a "remember me" kept on two devices.
One that a second address or account gets from a login with the same
value is no session, and neither is one that more than three User-Agents
or eight addresses carry, more than a session's owner and a thief.

If the app sets the cookie anew, the session follows it, and the old
cookie counts for another minute, for the requests already on their way.
A session without an account stays one in the counts however often its
cookie changes. An answer that deletes the cookie, for the same path and
domain, ends the session, on every worker.

**The device.** A login's POST sends other headers than the pages after
it, so the swarm can't tell the device. tempeh compares the User-Agent and
the part of the JA4 that stays put: the protocol, the TLS version and the
cipher suites. The extensions do not, as a resumed TLS session adds one
and a WebSocket offers another protocol. A browser that takes up HTTP/3
after the login offers other ciphers over QUIC, so the session keeps one
fingerprint per transport, as each first comes. A browser that updates
during a session changes its User-Agent, and a phone that moves from
Wi-Fi to mobile changes its address. Either alone is not
`session-moved`, which needs both.

**Identity providers.** With Keycloak, Authentik or AD FS, the login sets
the provider's cookie, and the app sets its own at the callback the
provider sends people back to. List that callback under `paths`: its
answer starts the app's session, without an account, as tempeh saw no
login there. It needs no login endpoint. A callback answers a request
without a valid state with a cookie too, so one address starts at most 20
sessions there per `window`, and when the 100,000 sessions tempeh keeps
are full, one without an account goes first.

**What it keeps.** An HMAC of the cookie with `login.key`, never the
cookie. The account's pseudonym stays in memory, with the session. The
event log has the session's pseudonym and what the rules saw of it, never
the account: the search finds a session's requests by `session:<id>`, and
the login that started it. Other workers, and a restart, take the sessions
over from the log, as far back as `ttl`.

> [!NOTE]
> Cookies only. An app that hands out a token in a JSON answer, for an
> `Authorization` header, has no session tempeh can follow. A harvester
> that copies the browser's User-Agent and TLS fingerprint and uses its
> address looks like the browser, and one that sends each request from
> another address makes the cookie look like one many clients carry
> after eight: its first requests are the ones the rules see.

## Unusual logins

A password that works is not proof that its owner typed it. tempeh
learns where each account's good logins come from, and once it knows an
account, says when a login comes from somewhere new to it: before the
upstream checks the password, and after, for the session it starts.

```yaml
login:
  unusual:
    enabled: true          # the default, with login endpoints
    learn: 3               # good logins before anything is unusual
    forget: 2160h          # a country, network or device not seen again for 90 days goes
    max_accounts: 100000   # the accounts kept; past it, the one longest without a good login goes
```

It learns from good logins only: the upstream answered, and not as the
endpoint says a failed login looks ([What a failed login is](#what-a-failed-login-is)).
A failed one is anyone's, so it teaches nothing. Until an account had
`learn` good logins, nothing about its logins is unusual. Then only a
coarse change counts:

| `login.unusual` | The login comes from |
|---|---|
| `new_country` | a country the account never logged in from |
| `datacenter` | a network that rents out servers, and the account never logged in from one |
| `tor` | Tor (an onion visitor, or a Tor exit as `T1`), and the account never logged in through it |
| `fast_travel` | another country than the account's last good login, farther than an airliner flies (1000 km/h) in the time between; also when both countries are the account's usual ones |

**How far is far.** tempeh measures between two countries the least
distance their land can be apart, on the dashboard's world map (2-degree
cells from Natural Earth): the nearest two of their cells, less the most a
cell adds. Neighbours, and coasts across a strait such as France and
Britain, are 0 apart, so a login from next door is never fast travel.
Vienna and São Paulo are at least some 7000 km apart: from one to the
other within seven hours is fast travel. `login.travel_from`,
`login.travel_kmh` and the trace say where the last good login was, how
far and how quick, also when it was not too quick; a rule can draw its
own line with them. A login through Tor has no country: it neither
travels nor moves the last one.

A network or a device new to the account is said, not counted:
`login.new_network` and `login.new_device` are true, and the trace shows
them. Phones change networks, browsers update; either alone is too
common to warn about. `login.known_logins` is how many good logins tempeh
learned of the account. All of them are there for one account named
plainly; a login that names several, or hides which (`account_ambiguous`),
gets none.

A good login from a new place becomes usual: someone who moves or
travels is unusual once, not for good. When it was unusual:

| | |
|---|---|
| Its session | the requests that carry it have `session.login_unusual`, the reasons, on every worker |
| Alert | `login_unusual` through [Apprise](alerts-apprise.md#alerts-apprise), once an hour per account at most |
| The dashboard | the trace says what was new, and *Logins* has *all unusual logins* and *the ones that got in*; the search field is `login_unusual` |

No rule acts on it by itself. Two to start from, in shadow:

```yaml
- id: login-unusual-step-up
  title: A login from a place new to the account
  when: login.attempt && "new_country" in login.unusual && "datacenter" in login.unusual
  action: challenge
- id: account-after-unusual-login
  title: The account settings after an unusual login
  when: '"new_country" in session.login_unusual && req.path.startsWith("/account/")'
  action: challenge
```

**What it keeps.** Per account pseudonym: how many good logins, when the
last was and from which country, and for each country, network number, and device (a hash of
the browser family and the part of the JA4 that [stays put](#sessions-after-the-login)) when it was last seen, at
most 16, 32 and 16. Never a name, never an address. It is kept every hour
and as tempeh stops, in `login-known.json.gz` next to `login.key` (whose
pseudonyms it holds) and, with [Redis](several-hosts-redis.md#several-hosts-redis),
there too. The workers learn from each other's decisions as the counts
do. A new `login.key` makes new pseudonyms: tempeh learns the accounts
again.

> [!NOTE]
> It knows countries, and how far apart they are at least, not towns: a
> login from a neighbouring country is as new as one from the other side
> of the world, and a VPN abroad is a new country, and a fast trip when it
> is switched on and off between logins. A thief who logs in from the owner's country, through
> a home network, is not unusual here. One who gets in from abroad is
> learned like a traveller: the alert is the moment to act. And a rule
> that challenges only unusual logins tells someone who tries an account
> from several countries which of them are its owner's.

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
whole. Only that endpoint's answers are read. A login the upstream never
answered (tempeh refused it, the upstream failed, the client went) counts
as an attempt only.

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
`login_account:<pseudonym>`, `session:<id>`. Log shipping sends `login`,
`login_failed` and `session`, so the search finds them in older decisions
too. A decision's trace names the session it carried, how old it is and
whether it came from elsewhere, with a link to its requests.

---

