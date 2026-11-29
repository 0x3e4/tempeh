# MCP servers

MCP servers (Model Context Protocol, Streamable HTTP) are called by
programs: Claude and ChatGPT connectors, IDEs, agents, SDK scripts. To
tempeh's browser checks they look like scripts. A challenge would lock them
out, and a fetcher from Claude's or ChatGPT's network that fails a bot check
would be turned away.

So an MCP endpoint gets checks of its own, and the browser checks stay out
of the way.

```yaml
mcp:
  endpoints:
    # Public, for Claude, ChatGPT and IDE clients, with OAuth
    - name: docs
      host: mcp.example.com
      path: /mcp
      origins: ["https://claude.ai"]   # browser-based clients you allow
      tools: {deny: ["delete_*", "admin_*"]}
      rate: 120                        # messages per minute per session
    # Internal, for known clients only; the server has no OAuth
    - name: ops
      host: ops.example.com
      path: /mcp
      auth: upstream
      clients: [10.0.0.0/8]
      methods: [initialize, ping, "notifications/*", "tools/*"]
```

## MCP endpoint options

| Key | What it does | Default |
|---|---|---|
| `name` | names the endpoint in decisions and stats | host and path |
| `host` | the host, or `*.example.com` for subdomains | |
| `path` | the endpoint, and everything below it | |
| `mode` | `shadow` records what would be refused | `enforce` |
| `auth` | `bearer`: 401 without a token; `upstream`: the server checks | `bearer` |
| `resource_metadata` | the metadata address that 401 names | see [below](#bearer-tokens-and-origin) |
| `origins` | browser origins allowed besides the endpoint's own | none |
| `clients` | only these addresses or networks may call | anyone |
| `methods` | allowed JSON-RPC methods (`tools/*` for a group) | all |
| `tools` | `allow` and `deny` filter `tools/call` by tool name | all tools |
| `max_body` | one message, read whole before the rules run | 256K |
| `rate` | messages per minute per session; more get 429 | no limit |
| `oauth_paths` | OAuth paths on the host that belong to the endpoint | the metadata documents |

## Matching MCP endpoints

Endpoints are configured by host and path, never recognised by what a
request says about itself: anyone can send an `Mcp-Session-Id`.

- A path covers everything below it (`/mcp` is also `/mcp/<id>`).
- A `*` stands for one whole segment, for services with a URL per server
  (`path: /servers/*/mcp`). The 401 then names the metadata of the path the
  request took (`/.well-known/oauth-protected-resource/servers/<id>/mcp`).
- `*.example.com` in `host` covers subdomains.

The endpoint's checks apply to every spelling some router takes for its
path (`/MCP`, `/x/..;/mcp`, `\mcp`). Being spared challenges and attack
mode takes the path as written, since
`/admin/..;/.well-known/oauth-protected-resource` is `/admin` to every
router but Tomcat's.

## What changes on an MCP endpoint

These apply to the path and everything below it.

### No browser checks on MCP endpoints

The default policies that judge browsers (`scripted-client`,
`no-user-agent`, `browser-without-accept-language`, `ua-tls-mismatch`,
`ai-bot-unverified`, `ai-operator-rate`) carry `!mcp.endpoint`. Add it to
your own rules of that kind.

A challenge, from a rule or `thresholds.challenge`, is skipped and recorded
as `mcp.no_challenge`. Attack rules, Sigma, bans, body limits and the
kernel blocklist still apply.

### OAuth metadata paths

The OAuth metadata is part of the endpoint. On the endpoint's host these
paths, and what is below them, get the same treatment, without a token,
since clients read them before they have one:

- `/.well-known/oauth-protected-resource`
- `/.well-known/oauth-authorization-server`
- `/.well-known/openid-configuration`

Add `/token` or `/register` to `oauth_paths` if your authorization server
lives on the same host. `oauth_paths` replaces the list, so name the
metadata documents too; a `*` in it stands for one whole segment. Leave the
page you log in on (`/authorize`) out: your browser opens it, not the AI
platform.

Those under `/.well-known/` are read with GET. The others take POST as
well, when asked for as written: another spelling of one
(`/admin/..;/oauth/token`) may reach another handler, so it is read with
GET only.

<details>
<summary>OAuth paths below the endpoint</summary>

An OAuth path may lie below the endpoint's (`/mcp/oauth`) and wins there:
what is below it is no MCP message.

A path below the endpoint as written that becomes an OAuth path only once
`;parameters` are dropped or `\` is read as `/`
(`/mcp/..;/.well-known/oauth-protected-resource`) is the endpoint, with its
token and tool checks: a router that serves `/mcp/` hands it to the MCP
server.

</details>

### Bearer tokens and Origin

With `auth: bearer` (the default) a request without a bearer token gets 401
and
`WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource<path>"`,
which is how an MCP client starts OAuth. `resource_metadata` overrides the
address. tempeh doesn't validate the token; the server does. With
`auth: upstream` tempeh leaves it to the server entirely.

A browser's `Origin` must be the endpoint's own or in `origins`. MCP servers
must check it against DNS rebinding, and tempeh does it for them.

### MCP protocol checks

Messages are POSTed JSON-RPC 2.0 (`application/json`), read whole up to
`max_body` (256K) before the rules run, so every method in a batch is seen.
Streams are GETs that accept `text/event-stream`; DELETE ends a session.
`MCP-Protocol-Version` must look like a version.

What can be checked on the headers (client, Origin, token, content type) is
checked before the body is read.

A message whose keys a server could read differently is refused: `"name"`
next to `"NAME"`, a key twice, or a key that only matches `method`,
`params`, `name` or `uri` when folded. Go's JSON decoder folds case, even
`ſ` to `s`; JavaScript and Python don't. Otherwise tempeh could check one
tool while the server runs another.

<details>
<summary>Memory for messages being read</summary>

All messages being read share 64 MiB. A message holds its `Content-Length`
of it (`max_body` when it has none), then only its size until the upstream
has answered. One client (an address, or an IPv6 /64) may hold 4 MiB of
it, and gets 429 beyond that. Beyond the 64 MiB a message gets 503 and
`Retry-After`.

</details>

### MCP calls, clients and rates

- **What may be called.** `methods` allows JSON-RPC methods. `tools.allow`
  and `tools.deny` filter `tools/call` by tool name (globs; deny wins).
  With an allow list, only those tools may be called.
- **Who.** `clients` restricts the endpoint to addresses. A visitor of an
  [onion service](onion-services-tor.md#onion-services-tor) is no internal client even though
  its address lies in `fc00::/7`: it matches only an entry inside
  `fc00:dead:beef:4dad::/96`, never a wider range around it.
- **How often.** `rate` caps messages per minute per session with 429 and
  `Retry-After`. Only sessions the server started count as sessions. An
  `Mcp-Session-Id` tempeh hasn't seen the server hand out counts towards the
  client's address (its /64 for IPv6), so making up a new one per message
  doesn't escape the limit.
- **Refusals cost no reputation.** One AI platform's address carries many
  people's MCP clients; a refused call must not get the platform blocked
  for everyone.
- **`mode: shadow`** records what would be refused (`mcp.tool`,
  `mcp.auth`, ...) without refusing it.

## MCP in rules and on the dashboard

Rules see:

- in CEL: `mcp.endpoint` (`true` on an MCP endpoint), `mcp.name` (which
  one), `mcp.kind` (`message`, `stream`,
  `end`, `preflight`, `discovery`), `mcp.method`, `mcp.methods`,
  `mcp.tools`, `mcp.resources`, `mcp.prompts`, `mcp.batch`, `mcp.valid`,
  `mcp.session`, `mcp.protocol_version` and `mcp.rate_1m`;
- in Sigma: `mcp.method`, `mcp.tool` and `mcp.resource`.

```yaml
  - id: mcp-file-resources
    title: MCP clients reading local files through a resource
    when: mcp.resources.exists(u, u.startsWith("file://"))
    action: block
```

The session id is redacted in the event log (`mcp-session-id` is in the
default `events.redact_headers`).

The dashboard lists **MCP calls** (endpoint and tool or method). A click
shows those decisions (`?mcp=docs: tools/list`, or `?mcp=docs` for all of
an endpoint's), and the trace has an *mcp* line.

## MCP servers on the dashboard

*configure / mcp* shows each endpoint as it is in effect: who may call it,
the browser origins, methods and tools it allows, its rate and largest
message. Beside that are its calls of the last 24 hours, the ones called
most, and what it refused lately (or would have, in shadow) with why. A
click on the calls shows its decisions.

Below them is tempeh's [own MCP server](mcp-access-to-tempeh.md#mcp-access-to-tempeh)
as it runs, read only, and the clients people allowed.

### Adding and changing MCP endpoints

Admins add, change, copy and take out endpoints there. tempeh writes them
into `mcp.endpoints` in tempeh.yaml, as [any change of the
dashboard](changing-things-from-the-dashboard.md#written-into-tempehyaml),
and every worker takes them up.

| Action | What it does |
| --- | --- |
| *add an MCP server* | a new endpoint at the end of the list, in shadow |
| *copy* | the add form, filled with an endpoint's settings, to change its name and path |
| *change* | the endpoint written anew where it stands |
| *enforce*, *to shadow* | its mode; enforce asks once more |
| *take out* | its path gets the browser checks again |

An endpoint takes its path out of the browser checks and challenges, so
the dashboard is careful with it:

- **Only admins**, and only on hosts tempeh serves (or `*.example.com`
  under a served wildcard).
- **Never a whole host.** A path of `/`, `/*` or only `*` segments is
  refused. Written by hand, it still works.
- **New ones start in shadow.** They record what they would refuse
  (`mcp.tool`, `mcp.auth`, ...) until you turn them to enforce.
- **The place stays.** The first endpoint that matches a request wins, so
  a change keeps the endpoint where it is in the list. The comment above
  it stays; comments inside it go.
- **Nothing written meanwhile is lost.** A change is made on the list as
  the page read it: if someone changed `mcp.endpoints` since, it is
  refused, and the page shows the list as it is now.
- **No defaults in the file.** Only what was set is written: an endpoint
  left at 256K gets no `max_body`.

An endpoint without a `name` is found by its host and path, and stays
without one. Where tempeh.yaml is not written (`write_config`, a read-only
file), the page only shows the endpoints. When the file holds endpoints
that differ from those in effect (changed by hand, not reloaded), it says
so, with *reload*.

### Allowing what an endpoint refused

Beside a refusal, the page offers to allow what was refused, with one
click and a second to confirm:

| Refused | One click |
| --- | --- |
| `mcp.tool` | the tool onto `tools.allow`, or off `tools.deny` where it is named there as it is |
| `mcp.method` | the method onto `methods` |
| `mcp.origin` | the origin onto `origins` |
| `mcp.client` | the address onto `clients` |

What a refused request named was its sender's to choose, so one click
never widens anything:

- **Names as they are.** A tool or method name with `*`, `?` or `[` is
  never offered: a tool called `*` would allow them all.
- **Patterns stay.** A tool refused by a pattern of the deny list
  (`delete_*`) is not offered; the page says which pattern, to change in
  the form.
- **One address.** A client is allowed as its own address, never its
  network. With [pseudonyms](privacy.md#privacy), the decision names one,
  and tempeh writes the address it stands for; the audit log keeps the
  pseudonym. An onion service visitor has no address of its own to allow.
- **Only what is missing.** What the endpoint allows by now is not
  offered, and the server says so if asked.

It is a change of the endpoint like *change*: written where it stands,
on the version of the list the page read, and comments inside the entry go.
`POST /v1/mcp/allow` does the same for the admin API.

The admin API has the same: `GET /v1/mcp/endpoints`, and for admins
`POST`, `PUT` and `DELETE /v1/mcp/endpoints/{name}` with the `version` of
the list the change was made on ([Admin API
reference](reporting-and-grafana.md#admin-api-reference)).

---

