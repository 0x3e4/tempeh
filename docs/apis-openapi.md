# APIs (OpenAPI)

Most APIs describe themselves: FastAPI, Spring, NestJS, ASP.NET and most
other frameworks serve an OpenAPI document of every endpoint, with its
parameters and the body it takes. tempeh reads that document and checks
each request against it.

So the rules can tell an API's own clients from a scanner guessing
endpoints, or from a request with fields the API never asked for. Requests
that are not in the document are refused, not just requests that look like
an attack (a positive security model).

```yaml
openapi:
  apis:
    # The document is looked for on the upstream: /openapi.json,
    # /api/openapi.json, /swagger.json, /v3/api-docs, ...
    - host: shop.example.com
    # Or named: a path on the upstream, a URL, or a file
    - name: billing
      host: api.example.com
      path: /billing           # only requests below it are checked
      spec: /billing/openapi.json
    - host: partner.example.com
      file: /etc/tempeh/partner-api.yaml
    # One document for every subdomain, fetched under one name
    - host: "*.tenants.example.com"
      document_host: demo.tenants.example.com
    # The API's own documentation pages are not in its document
    - host: app.example.com
      unchecked: [/docs, /redoc]
```

## OpenAPI options

| Key (`openapi.apis`) | What it does | Default |
|---|---|---|
| `name` | names the API in decisions | host and path |
| `host` | the host, or `*.example.com` for subdomains | |
| `path` | only requests at and below it are checked | the document's server path, or the whole host |
| `base` | what the document's paths are relative to | its first server's path |
| `spec` | `auto`, a path on the upstream, an `http(s)://` URL, or `none` | `auto` |
| `file` | a document on disk, in place of `spec` | |
| `document_host` | for a `*.` host: the served name its document is fetched under | |
| `refresh` | how often the document is fetched again | 10m |
| `max_body` | a body is read whole up to this to check it | 1M |
| `unchecked` | paths the document is not about, with what is below them | none |

Settings apply on reload.

## Where the API document comes from

With `spec: auto` (the default) tempeh asks the upstream that serves the
host for the usual paths, first below `path` and then from the root, the
same way requests get there. It uses the first OpenAPI 3 document it finds
that reaches the same backend as `path`: one at the root that another
route sends elsewhere describes another API, and is left alone. Without a
`path`, the document's own base says what it covers, wherever it is found.

**One document per API.** Every request under an API's `path` is checked
against its one document, whichever route takes it. Where routes send
parts of that path to different backends (`/api/v2` to a second one, a
`when` on a version header, GET and POST to different services), give
each backend's API an entry with its own `path`, or point `spec` or `file`
at one document that holds them all. tempeh names such APIs (with a
`path`, their document fetched from the upstream) when the config loads,
in the log, in `tempeh check` and in the answer to a reload.

`spec` can also be a path on the upstream, or an `http(s)://` URL. A user
and password or a key in its query are kept out of the status, the
dashboard and the log. A URL is never fetched from the cloud's instance
metadata, nor by a redirect there or to another scheme (at most three
redirects); loopback stays, for docs served on the same host. Only
tempeh.yaml names such a URL: a [restore](backup-and-restore.md#putting-sections-back)
does not bring in one the file lacks. `file` reads one from disk, which
`tempeh check` already loads.

A `*.` host that fetches its document from the upstream (`spec: auto` or a
path) names in `document_host` the served name it is fetched under. One
document serves every subdomain, so no request's Host may pick where it
comes from. Only hosts tempeh serves (`hosts`) start a fetch, of a document
or of robots.txt.

Documents are read in JSON or YAML, OpenAPI 3.0 or 3.1, up to 16 MiB.
Swagger 2.0 needs converting first.

**When it is read.** The first request to the API fetches the document,
then it is fetched again every `refresh` (10m). Requests are never held up
for it: until the document is in, they are not checked. When a fetch fails,
the last document stays in force.

`tempeh ctl openapi` and `GET /v1/openapi` show which document each API
uses, where it was found and the last error. The log notes each document
loaded.

## APIs on the dashboard

Admins add, copy, change and take out APIs on the *apis* page. tempeh
writes them into `openapi.apis` in tempeh.yaml, as [any change of the
dashboard](changing-things-from-the-dashboard.md#written-into-tempehyaml),
and every worker takes them up. *copy* opens the add form with an API's
settings, to change its name and path.

The document comes from the upstream there: `auto`, a path on it, or
`none`. A `spec` URL and a `file` are set in tempeh.yaml only, as they have
tempeh fetch or read what a page would name, and its error tell what is
there. An API that has one keeps it when it is changed on the page; a copy
of it looks on the upstream. The page and `GET /v1/openapi/apis` show such a
URL without its user, password, query and fragment, to admins too; sent
back as shown, it keeps the URL tempeh.yaml has, key and all.

As for [MCP endpoints](mcp-servers.md#adding-and-changing-mcp-endpoints):
only hosts tempeh serves; a change keeps the API's place in the list, and
the comment above it, while comments inside it go; a change made on a list
someone changed meanwhile is refused; defaults (`refresh: 10m`,
`max_body: 1M`) are not written. Where tempeh.yaml is not written, the page
only shows the APIs. The admin API has `GET/POST /v1/openapi/apis` and
`PUT/DELETE /v1/openapi/apis/{name}`.

## What is checked against the document

**Which requests.** `path` limits the API to a part of the host. By
default it is the path of the document's first server (`/api` for
`servers: [{url: /api}]`), or else the whole host. The document's paths
are taken as relative to `base` (default: that same server path).

**What is left out.** The document itself is never checked, nor what
`unchecked` lists: paths, as visitors request them, that the document is
not about, each with what is below it. The API's own documentation pages
are the usual case (`unchecked: [/api/docs, /api/redoc]` for FastAPI's
Swagger UI and ReDoc).

Their requests are not checked and not learned as missing from the
document, and what was learned there before no longer counts; the rules
still see them. tempeh leaves no such page out on its own: an app may serve
endpoints under `/docs`.

**Paths and methods.** The path and the method must be in the document.

- A literal segment wins over a template (`/items/latest` before
  `/items/{id}`).
- HEAD counts as GET, OPTIONS on a known path as a CORS preflight, and a
  trailing slash is ignored.
- A path parameter is one segment, and an encoded slash stays in it:
  `/targets/registry.example.com%2Forg%2Fimage/history` is
  `/targets/{target}/history` with the target
  `registry.example.com/org/image`.
- A segment that hides `.` or `..` between encoded slashes is read as the
  decoded path, the one an upstream that decodes would route.

**Parameters and bodies.** Path, query and header parameters are checked
against their schemas, numbers and booleans read from their text, arrays
split by their `style`. A JSON or form body is checked against its schema;
other types only by their media type.

**Bodies.** A body is read whole, up to the API's `max_body` (1M), before
the rules run, gzip and deflate taken off first (deflate as zlib, else raw
DEFLATE). All bodies read that way share 64 MiB. A larger body is checked
while it streams, as any other, and `api.body_unchecked` says its schema
was not checked; so does a body whose encoding tempeh can't take off.

### Supported schema keywords

`type`, `enum`, `const`, `required`, `properties`, `additionalProperties`,
`patternProperties`, `items`, `prefixItems`, lengths, counts and ranges,
`multipleOf` (exactly, without rounding), `pattern` (as RE2; one RE2 can't
read is skipped), `uniqueItems`, `allOf`, `anyOf`, `oneOf`, `not`,
`nullable` (3.0) and local `$ref`s, recursive ones too.

- A `readOnly` property is never required in a request.
- A key in a request body that is a declared property only without case
  (`ROLE` for `role`) is a violation. Go's `encoding/json` and .NET's
  serializers bind it to the property, so its value would reach the app
  unchecked.
- `format` is not checked, and neither are external references.

## API rules

Rules see:

| Field | Holds |
|---|---|
| `api.checked` | a document covers the request |
| `api.name` | the API's name |
| `api.operation` | the `operationId`, or `GET /items/{id}` |
| `api.unknown` | path or method not in the document |
| `api.violations` | a list such as `query.limit: is more than 100`, at most 10 |
| `api.body_unchecked` | the document describes the body, and tempeh did not have all of it to check |

A violation of a body reads like `body.is_admin: is not a property it may
have`. Two default rules watch in shadow mode:

| Rule | When | Does |
|---|---|---|
| `api-unknown-endpoint` | `api.unknown` | block |
| `api-schema-violation` | `size(api.violations) > 0` | block |

A document that lags behind the code makes them fire for the API's own
clients, so watch them before you enforce them (`tempeh ctl events -rule
api-unknown-endpoint`). The trace and the dashboard name the operation and
each violation. To enforce for one API only:

```yaml
  - id: billing-api-only
    title: Only what the billing API describes
    when: api.name == "billing" && (api.unknown || size(api.violations) > 0)
    action: block
```

A reverse proxy's auth request carries no body, so there only the path and
the parameters are checked. On an [MCP endpoint](mcp-servers.md#mcp-servers) its own
checks apply instead.

## What clients use (discovery)

Not every API has a document, and not every document has every endpoint.
So tempeh also learns, for each API in `openapi.apis`, the endpoints its
clients use. It learns from every request the upstream answered with 2xx
or 3xx: a scanner's guesses mostly get 404, and a refused request never
gets there. For an API without a document, `spec: none` makes tempeh only
learn:

```yaml
openapi:
  apis:
    - name: orders
      host: api.example.com
      path: /v2
      base: /v2
      spec: none
```

### What is learned per endpoint

An endpoint is a method and a path. Segments that name one thing among many
(numbers, UUIDs, hashes, tokens) become parameters (`/orders/{id}`, as
[Costs](costs.md#costs) groups routes). When the request matched the document, the
document's own path and `operationId` are used. For each endpoint tempeh
keeps:

- calls, answers by class, first and last seen;
- the query parameters and their types, and the content types;
- the shape of JSON and form bodies: types, formats such as `uuid`,
  `date-time` and `email`, and the properties every one of at least five
  objects had.

The shape is taken from every body at first, then from one in 50, up to 64
KiB each.

<details>
<summary>Discovery bounds</summary>

Up to 1000 endpoints per API (further requests are counted as dropped), 50
query parameters per endpoint and 64 properties per object, nested up to 8
deep. Paths longer than 8 segments, and paths with braces in them, are not
learned.

</details>

### Endpoints the document lacks

An endpoint clients use that the document does not have is marked: an API
nobody wrote down (a *shadow API*), an old version still in use, or a
document behind the code. `tempeh ctl openapi` counts them per API. The
document as it is now decides: once it has the endpoint, or lost it, the
mark follows with the next read of the document.

On the *apis* page an endpoint opens the decisions of its operation. For
one the document lacks, it opens all the API's requests the document lacks
(`api=` and `op=` on `/v1/events`, `-api` and `-op` on `tempeh ctl
events`, `op=unknown`). The trace's *api* line does the same, and a
filtered list can be [shared](sharing-a-decision.md#sharing-a-decision).

### A draft document

What was learned can be written as an OpenAPI 3.1 document:

- the dashboard's *apis* page downloads it;
- `tempeh ctl openapi <api> -draft` prints it;
- `GET /v1/openapi/draft?api=<name>` returns it.

Endpoints the document lacks carry `x-tempeh-undocumented: true`. The draft
holds what clients sent, not what the API takes, so read it and fill it in.
Then give it to tempeh as the API's `file` and its requests are checked
against it.

### Where learned endpoints are kept

Each worker learns from its own share of the traffic and saves what it
learned every minute and when it stops: to `openapi-learned/<node>.json`
next to `state.bans_file`, or with `cluster.redis` to Redis. A restarted
worker carries on from there. Every worker lists and drafts what all of
them learned, the others' share as of their last save.

An API whose settings change (`host`, `path`, `base`, `spec` or `file`)
starts over. Without `state.bans_file` or Redis it stays in memory;
download the draft to keep it.

---

