# Signing in and roles

There are two ways in:

- **A login proxy** in front decides (`auth: proxy`, the default).
- **tempeh signs people in itself** with an OpenID Connect provider
  (`auth: oidc`): Authentik, Keycloak, Entra ID, Google, Zitadel and others.

Either way, roles say who may do what.

| Role | May |
| --- | --- |
| `viewer` | read everything, test rules |
| `operator` | also ban and unban, unblock from the kernel list, forgive or always allow a client, bypass and challenge everyone, set rule modes and rule exceptions, share decisions, drain an upstream address or put it in maintenance |
| `admin` | also add and remove rules and Sigma rules, hosts, routes and bot rules, reload, fetch the Sigma rules; tokens, the pages, alerts, address lists and the lookups; read the audit log |

```yaml
dashboard:
  hosts: [tempeh.example.com]
  actions: true
  auth: oidc
  roles:                       # by kind: group:, user:, email: or sub:
    admin: [group:tempeh-admins]
    operator: [group:soc, email:carol@example.com]
    viewer: []                 # empty: everyone who gets in may read
  oidc:
    issuer: https://id.example.com/application/o/tempeh/
    client_id: tempeh
    client_secret_file: /run/secrets/oidc   # or client_secret: inline, or TEMPEH_OIDC_CLIENT_SECRET
```

## Signing in with OpenID Connect

### At the provider

Register a web application with the redirect URL
`https://tempeh.example.com/auth/callback` (the first of
`dashboard.hosts`). When the dashboard sits under a path of another site,
set `oidc.redirect_url` (`https://example.com/tempeh/auth/callback`).

A confidential client with a secret or a public one without: tempeh uses
PKCE either way. The groups have to reach the ID token:

| Provider | Groups |
| --- | --- |
| Authentik | in `groups` with the `profile` scope; pick a *Signing Key* on the provider |
| Keycloak | a *Group Membership* mapper on the client (full group path off), or list the users |
| Entra ID | group object ids once *groups claim* is on; name those, or use app roles with `groups_claim: roles` |
| Google | no groups: list addresses with `email:` |

Some providers want a `groups` scope for it: add it to `oidc.scopes`.

> [!NOTE]
> tempeh takes ID tokens signed with RS256, PS256, ES256, ES384 and EdDSA
> only. Without a *Signing Key*, Authentik signs with the client secret
> (HS256), which tempeh refuses.

### OIDC settings

| Key (`dashboard.oidc.`) | What it does | Default |
| --- | --- | --- |
| `issuer` | the provider, as it names itself exactly (with or without its trailing slash); `TEMPEH_OIDC_ISSUER` | |
| `client_id` | the client registered there; `TEMPEH_OIDC_CLIENT_ID` | |
| `client_secret`, `client_secret_file` | its secret, inline or in a file; `TEMPEH_OIDC_CLIENT_SECRET`; neither for a public client | |
| `redirect_url` | the redirect URL registered | `https://<first of dashboard.hosts>/auth/callback` |
| `scopes` | the scopes asked for | `[openid, profile, email]` |
| `user_claim` | the claim that names the user | `preferred_username`, then `email`, then `sub` |
| `groups_claim` | the claim that lists the groups | `groups` |
| `session` | how long a sign-in lasts | `8h` |
| `ask_name` | ask for a name before the provider ([The sign-in page](#the-sign-in-page)) | on |

## Who gets which role

- **The role of a person** is the highest whose list names one of their
  groups, their user name (`oidc.user_claim`), their email address or
  their subject. An address counts only when the provider does not say it
  is unverified.
- **The account at the sidebar's foot** shows the role and which of the
  person's names gave it (`group:soc`, `email:anna@example.com`). Only
  their own names show, never the lists in `dashboard.roles`.
- **Without any roles,** a login proxy lets in admins, as
  `dashboard.actions` always did, and OIDC lets in viewers: everyone the
  provider knows must not be able to turn tempeh off. tempeh says so when
  it starts.
- **With a `viewer` list,** people it does not name don't get in at all.
- **Roles are looked up on every request,** from what the provider said at
  the sign-in. Taking someone out of `roles` locks them out at once; a group
  you add to `roles` counts from their next sign-in.

### Kinds of names

Each entry says what it names, before a colon:

| Entry | Names |
| --- | --- |
| `group:soc` | a group from `oidc.groups_claim` or `groups_header` |
| `user:carol` | the user name from `oidc.user_claim` or `user_header` |
| `email:carol@example.com` | with OIDC, an email address the provider has not called unverified |
| `sub:8f2c…` | the provider's subject, exactly |

An entry with a kind names nothing else. Case does not count, for the
letters A to Z only; a subject is compared exactly.

An entry without a kind names a group, a user name or an address alike,
as before kinds. That is a risk where people may pick their own user name
at the provider: one who calls themselves `tempeh-admins` would get the
role of `[tempeh-admins]`. tempeh warns of every such entry when it starts
and on a reload; write the kind before it.

The user claim is a user name, whatever it holds. With `user_claim: email`
or a provider that falls back to the address, `user:` names it, and
`email:` only when the provider does not call the address unverified.

> [!WARNING]
> Write kinds only once every tempeh that reads this file (every worker,
> every host of a cluster) runs 0.43.0 or later, and take them out before
> going back to an older one. An older tempeh reads `group:tempeh-admins`
> as a plain name, which anyone who may pick their user name could take.

Behind a login proxy there are users and groups only: `email:` and `sub:`
come with OIDC, and tempeh warns of them otherwise. It warns too of a
word before a colon that is no kind (`groups:soc`).

Sessions and MCP grants from before kinds hold their names without one.
Only entries without a kind name them, so once you write kinds, people
sign in again, and MCP clients are allowed again, to have their role.

## Sessions and signing out

- **A sign-in lasts `oidc.session`** (8h): a cookie signed with a key every
  worker shares (`dashboard.key` next to `state.bans_file`, or the
  cluster's). It counts on all of them and across restarts. Nothing is
  stored.
- **Signing out** (the account at the sidebar's foot) ends the sign-in at tempeh. The session
  at the provider stays, because ending it would sign the person out of
  every other application, so the next sign-in may not ask for a password.
- **The audit log** has every sign-in, refused ones with why, and every
  change with who and which role.
- **Reloading:** `dashboard.auth` and `dashboard.oidc` need a restart;
  `roles`, `groups_header`, `proxy_proof` and `oidc.ask_name` apply on
  reload. Once a reload has seen `auth: oidc` in place of `proxy`, the
  dashboard answers nobody until the restart.

## The sign-in page

Without a sign-in, the page is a short sign-in page. It asks for an email
address or user name first and goes on to the provider only with one
(`oidc.ask_name`, on by default). The name goes along as `login_hint`, so
the provider's page opens with it filled in, where the provider supports
that (most do). Under the provider's name the page says where people are
sent (*id.example.com asks for your password next*, from `oidc.issuer`).

Every name goes on alike. tempeh does not check it against `roles` first,
which would tell anyone which names may in (and groups are known only after
the sign-in). Who gets in is decided once the provider has said who signed
in, as ever.

`ask_name: false` sends the browser on to the provider at once instead,
with a button that names it. Either way, a chat app that fetches a link to
the dashboard reads its preview on this page, not the provider's sign-in
page.

When a sign-in goes wrong (the provider cannot be reached, refuses, or
answers what does not belong to this sign-in), the same page says what
happened, with a red rule on top, and asks again.

<details>
<summary>Why the name is in no URL</summary>

The name goes in a form's body, so it is in no URL of the dashboard, its
history or a proxy's log. tempeh answers the form with a short *Signing in*
page that moves on to the provider at once, not with a redirect: the
dashboard's CSP allows forms to send only to the dashboard
(`form-action 'self'`), and browsers hold a form's redirects to that too.

</details>

**Behind the panel,** the sign-in pages draw the world in dots with requests
flying in to the panel, a few refused at its edge. It is an illustration
made up in the browser, and says so: before a sign-in the page has no data,
so it shows nothing an attacker could read their own traffic from.

It costs well under one percent of a core, rests while the tab is hidden
and stands still for people who ask for reduced motion. Without scripts the
page is the same, without the picture.

## Roles behind a login proxy

Behind a login proxy, roles work the same with the groups it sends.
`groups_header` names the header with the groups, and `user_header` the
user:

| Login proxy | `groups_header` |
| --- | --- |
| Authentik | `X-authentik-groups` |
| oauth2-proxy | `X-Forwarded-Groups` |
| Authelia | `Remote-Groups` |

`|` and `,` separate the groups. As with the user, the proxy must replace
whatever a client sent in it.

## The login proxy's secret

Behind a login proxy, the dashboard believes the headers it gets. Whoever
reaches its port past the proxy, such as another container on the same
network, can write them too, and is an admin where no roles are set. A
secret only the proxy knows closes that way:

```yaml
dashboard:
  proxy_proof:
    secret_file: /run/secrets/dashboard-proof   # openssl rand -hex 32
    header: X-Dashboard-Proof                   # the default
```

A request without the secret, or with a wrong one, gets 403: the page, its
files and every change. There is no grace period, so set the header in the
proxy first. `./setup.sh` offers to do this: it makes the secret in
`config/dashboard-proof`.

To add it by hand, make the file, let tempeh (uid 65532) read it, and mount
it into every worker *before* you write `proxy_proof`. tempeh does not start
with a file it cannot read:

```sh
openssl rand -hex 32 | sudo tee config/dashboard-proof >/dev/null
sudo chown 65532 config/dashboard-proof && sudo chmod 0440 config/dashboard-proof
```

```yaml
# compose.yml, each worker; then: docker compose up -d
volumes:
  - ./config/dashboard-proof:/run/secrets/dashboard-proof:ro
```

Your login proxy, or the proxy that asks it (forward auth), sets the header:

| Proxy | Where the header goes |
| --- | --- |
| nginx | `proxy_set_header X-Dashboard-Proof "<the secret>";` beside `proxy_pass` |
| Caddy | `header_up X-Dashboard-Proof "<the secret>"` in `reverse_proxy` |
| Traefik | a `headers` middleware with `customRequestHeaders` |
| oauth2-proxy | `injectRequestHeaders` in its alpha configuration, the value in base64 |
| Authentik's outpost as the proxy | a scope mapping on the provider that returns `additionalHeaders` |

With forward auth (`auth_request`, `forwardAuth`) that is nginx, Caddy or
Traefik. For Authentik in proxy mode, the scope mapping's expression is:

```python
return {"ak_proxy": {"user_attributes": {"additionalHeaders": {
    "X-Dashboard-Proof": "<the secret>",
}}}}
```

Where tempeh itself forwards the dashboard's host to that port, the header
passes through it, so set it in the proxy in front. Give that route no
health check of its own: it would come without the secret.

A name of your own for the header should end in `-proof`. Decisions and logs
hide such a header always, any other only once tempeh knows of it.

### Changing the secret

Add a new one below the old one and reload every worker. Both are good now:

```sh
printf '\n%s\n' "$(openssl rand -hex 32)" | sudo tee -a config/dashboard-proof >/dev/null
docker compose exec tempeh-a tempeh ctl reload   # and every other worker
```

With workers on several hosts behind one login proxy, add the same new
secret on every host first, and take the old one out on every host later.

Set the new one in the proxy (`sudo tail -n 1 config/dashboard-proof` shows
it). Then take the old one out and reload again:

```sh
new=$(sudo tail -n 1 config/dashboard-proof)
[ -n "$new" ] && echo "$new" | sudo tee config/dashboard-proof >/dev/null
docker compose exec tempeh-a tempeh ctl reload   # and every other worker
```

Write into the file as here. An editor may put a new file in its place,
which a running container does not see until it is created anew.

### Good to know

The [audit log](reporting-and-grafana.md#audit-log) says when requests come
without the secret, at most once a minute with how many there were.

An SSH tunnel to the port no longer opens the dashboard on its own: it does
not send the header. With `auth: oidc` there is no login proxy to trust,
and `proxy_proof` is refused.

The secret does not undo what somebody did before it was there. Look through
the bans and rules, and through the clients allowed on the
[MCP page](mcp-access-to-tempeh.md#mcp-access-to-tempeh): their access is
their own and goes on.

## Serving the dashboard

The dashboard has a listener of its own:

```yaml
# tempeh.yaml
dashboard:
  listen: ":9100"   # its own listener; empty (the default) disables it
```

> [!WARNING]
> The dashboard shows client addresses and request paths. Either serve it
> only through an authenticating proxy (Authentik, oauth2-proxy, nginx basic
> auth) and never publish the port, or let tempeh sign people in itself
> with OpenID Connect (see [Signing in and roles](#signing-in-and-roles)).
> Have the proxy send [a secret](#the-login-proxys-secret), so nobody gets
> in past it.
> Set `dashboard.hosts` to the name it is opened under: requests naming any
> other host (a page using DNS rebinding to reach the port) get 421.
> Without it, only an address or `localhost` is answered (an SSH tunnel, the
> address itself), never a name.

What it serves:

- **Read-only, unless `dashboard.actions`.** The page and the endpoints it
  reads under `/api/` (`status`, `stats`, `rules`, `bans`, `events` and
  more), all `GET`, with `/api/stream` held open for what changes. Two
  `POST`s change nothing: `/api/rules/test` only evaluates, and accepts
  same-origin JSON only; `/api/pages/preview` renders a draft of the pages.
  Without `actions`, bans, rule modes, rules and reloads go through
  `tempeh ctl`.
- **Separate from the admin API.** It needs no token, and the
  token-protected admin API can stay on `127.0.0.1`.
- **Self-contained.** The page, its scripts, its font, the flags and the map
  are compiled into the binary. It makes no requests to other hosts, and a
  strict Content-Security-Policy is set. The page and what `/api/` answers
  are never stored; the styles, scripts, fonts and images, which hold no
  data, are kept by the browser, so each sign-in page wears its styles at
  once. The pages ask for the scripts and styles with a version taken from
  all of them (`app.js?v=…`): after an update every one has a new address,
  so a browser never runs the old scripts with the new page, even behind a
  CDN that keeps files for hours whatever the answer says (Cloudflare's
  *Browser Cache TTL*). Asked for so, a file is kept for a year; asked for
  without the version, it is asked after by its ETag.

Behind nginx with Authentik's outpost, or any `auth_request` setup, it is one
more vhost:

```nginx
server {
    listen 443 ssl;
    server_name tempeh.example.com;
    # ssl_certificate ...; auth_request /outpost.goauthentik.io/auth/nginx; ...

    location / {
        proxy_pass http://172.30.0.11:9100;   # tempeh on the shared network
        proxy_set_header Host $host;
        proxy_set_header X-Dashboard-Proof "<the secret>";             # dashboard.proxy_proof
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;   # who it is, for the audit log
    }
}
```

With nginx's address in `trusted_proxies`, the [audit log](reporting-and-grafana.md#audit-log)
names the person's address and nginx's beside it; without, it names
nginx's. The same holds when tempeh itself forwards the dashboard's host to
the dashboard's port: tempeh sets `X-Forwarded-For`, and the address it
connects from (its own on that network) goes into `trusted_proxies`.

The dashboard serves this documentation itself under `docs/`, to those
signed in: the image brings the site along in `/usr/share/tempeh/docs`
(`dashboard.docs_dir`). It loads nothing from elsewhere, so it works on a
host without internet too, and no other container is needed for it, behind
HAProxy as behind nginx.

The *Docs* link at the foot of the sidebar (in the menu on a phone) opens
it in a new tab. `dashboard.docs_url` sends the link elsewhere: to the
documentation as a site of its own (`TEMPEH_DASHBOARD_DOCS_URL`, or what
`./setup.sh` writes when it publishes one); `docs_url: ""` takes the link
off. Left at its default, the link goes to `docs/`, or to tempeh's README
for an image built without the documentation (`--build-arg DOCS=off`). Signing
in with OpenID Connect from a docs page lands on the dashboard; the link
takes you back.

