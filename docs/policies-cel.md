# Policies (CEL)

Policies live in `policies/*.yaml` and are written in
[CEL](https://cel.dev), Google's expression language (also used by
Kubernetes). Expressions are type-checked when loaded, and each one has a
cost limit per request; a request past it counts as matched by a rule
that decides ([Fail-open](running-it-for-real.md#fail-open)).

```yaml
rules:
  - id: scripted-login
    title: Login attempts from scripts
    when: req.method == "POST" && req.path.startsWith("/login") && client.category == "tool"
    action: tarpit
  - id: ua-tls-mismatch
    when: client.ua_tls_mismatch
    score: 40
  - id: ai-training-crawlers
    when: client.category == "ai_crawler"
    action: block
    mode: shadow
  - id: admin-auth-failures
    phase: response
    when: resp.status in [401, 403] && req.path.startsWith("/admin")
    score: 10
```

tempeh's own rules, and those others publish, can be kept up to date
between images: [Subscribing to rules](subscribing-to-rules.md#subscribing-to-rules).

## Policy rule keys

| Key | What it does | Default |
| --- | --- | --- |
| `id` | the rule's name; unique across all policy files | required |
| `title` | shown in the dashboard and the trace (`description` stands in without one) | |
| `when` | the CEL condition; must be a boolean | required |
| `action` | `allow`, `block`, `tarpit`, `challenge`, `labyrinth` or `score` ([what they do](how-a-decision-is-made.md#how-a-decision-is-made)) | `score` |
| `score` | points added when it matches; may be negative | 0 |
| `mode` | `enforce`, `shadow` or `off` | `enforce` |
| `phase` | `request`, or `response` for rules on `resp.status` (these cannot `allow`) | `request` |
| `tags` | a list of labels; `exploit`, `credentials`, `recon`, `scraping` or `flood` names the kind of [attack](attacks.md#what-an-attack-is) a match is part of | |
| `rate` | match only past a count ([below](#counting-with-rate)) | |
| `report` | what to tell AbuseIPDB a block by it was, such as `[web_app_attack]` ([Reports to AbuseIPDB](sigma-rules.md#reports-to-abuseipdb)) | |

A file that fails to load reports every broken rule, and the others still
load. A rule whose `id` is used by another is refused.

## Policy variables

| Variable | Fields |
|---|---|
| `req` | `id`, `ip`, `method`, `scheme`, `host` (the raw header), `host_normalized` (lowercase, without port and trailing dot), `path` (raw), `path_normalized` (decoded, `//`, `./`, `../` resolved; use this for path checks), `path_decoded`, `query`, `query_decoded`, `uri`, `proto`, `ua`, `headers` (map, lowercase names), `header_names` |
| `req`, set by tempeh | `robots` (`allow`, `disallow` or `""`, by the file tempeh answers; see [AI bots and agents](ai-bots-and-agents.md#robotstxt-enforced)), `labyrinth` (a link of the [labyrinth](ai-bots-and-agents.md#labyrinth) followed), `route`, `cost` (see [Costs](costs.md#costs)), `backend` (the route that took it; see [Routes and backends](routes-and-backends.md#routes-and-backends)), `proxy` (the trusted proxy it came through: `cloudflare`, `cloudfront`, `fastly`, `bunny`, `trusted` or `""`; see [Behind a CDN](behind-a-cdn.md#in-the-rules)), `bad_base64` (list of where Base64 has impossible padding: `path`, `query:<name>`, `cookie:<name>`, `header:<name>`), `sqli`, `xss` (lists of query parameters; see [Injection in values](#injection-in-values)) |
| `client`: who | `ip`, `category`, `ua_family`, `bot`, `bot_verified`, `verified_by`, `verifiable`, `bot_refuted`, `operator`, `ai_purpose`, `signature_agent`, `operator_rate_1m`, `claims_browser`, `bot_score` (0 to 100; see [Bot management](bot-management.md#bot-management)) |
| `client`: signals | `ua_tls_mismatch`, `browser_gaps` (list; see [Client signals](client-signals.md#client-signals)), `ua_os_mismatch`, `ua_h2_mismatch`, `rtt_gap_ms`, `returning` (see [Swarms](swarms.md#swarms)), `header_hash` |
| `client`: where from | `country` (see [Countries](countries-geoip.md#countries-geoip); `""` without), `asn`, `as_org`, `hosting`, `feeds` (list; see [Address lists](sigma-rules.md#address-lists)), `lookups` (a map, see below), `onion` (a visitor of the [onion service](onion-services-tor.md#onion-services-tor)) |
| `client`: last minute | `rate_1m`, `errors_1m`, `not_found_1m`, `distinct_paths_1m`, `cost_1m`, `early_retries_1m`, `penalty` |
| `client`: network | `net`, `net_rate_1m`, `net_clients_1m`, `net_alike_rate_1m`, `net_alike_clients_1m`, `net_penalty` (see [Swarms](swarms.md#swarms)) |
| `tls` | `present`, `ja4` and its parts `ja4_a`, `ja4_b` (the cipher suites' hash), `ja4_c` (the extensions' hash), `ja4_r` (unhashed), `version` (`13` for TLS 1.3), `sni`, `alpn`, `grease`, `cipher_count`, `ciphers`, `extensions` (without the server name and ALPN, as in the JA4), `sig_algs` (lists of 4-digit hex, empty without `ja4_r`), `group` (the key exchange agreed), `pq` and `pq_offered` (it was post-quantum, the hello offered one; `group` is empty where tempeh saw no key exchange, behind a proxy too, so read these with `tls.group != ""`; see [Post-quantum TLS](post-quantum.md#seeing-it)), `rtt_ms` (see [The TLS hello](client-signals.md#the-tls-hello)) |
| `tcp` | `present`, `fingerprint`, `os` (`linux`, `windows`, `darwin` or `""`), `ttl`, `hops`, `mss`, `rtt_ms` (Linux, TCP accepted by tempeh; see [Client signals](client-signals.md#client-signals)) |
| `h2` | `present`, `fingerprint`, `settings`, `window_update`, `priorities`, `pseudo_order` (`m,a,s,p`), `header_order` (list) (HTTP/2 with TLS terminated by tempeh; see [Client signals](client-signals.md#client-signals)) |
| `h1` | `present`, `fingerprint`, `header_order` (list, as sent), `host_first` (HTTP/1.1 from the client itself, not through a trusted proxy; see [Client signals](client-signals.md#client-signals)) |
| `resp` | `status` (response phase only, otherwise 0) |
| `swarm` | `id`, `rate_1m`, `ips_1m`, `uris_1m`, `per_ip`, `spread`, `cookieless`, `refererless`, `cleared`, `returning`, `blocked`, `penalty`, `cost_1m` (see [Swarms](swarms.md#swarms)) |
| `mcp` | `endpoint`, `name`, `kind`, `method`, `methods`, `tools`, `resources`, `prompts`, `batch`, `valid`, `session`, `protocol_version`, `rate_1m` (see [MCP servers](mcp-servers.md#mcp-servers)) |
| `api` | `checked`, `name`, `operation`, `unknown`, `violations` (list), `body_unchecked` (see [APIs (OpenAPI)](apis-openapi.md#apis-openapi)) |
| `login` | `attempt`, `endpoint`, `account`, and counts of attempts and failures per client, account, swarm and overall, and per swarm over a day (see [Logins](logins.md#logins)); `unusual`, `known_logins`, `new_network`, `new_device`, `travel_from`, `travel_kmh`: what is new about the login's place for its account (see [Unusual logins](logins.md#unusual-logins)) |
| `session` | `known`, `via`, `age`, `device_changed`, `client_changed`, `login_unusual`, and the accounts' sessions per client and swarm: the session a good login started (see [Sessions after the login](logins.md#sessions-after-the-login)) |
| `anomaly` | `host`, `route` (an anomaly is open on the request's host, its route), `metrics` (list: `requests`, `status_4xx`, `novel_network`...), `new` (list: `country`, `network`, `ja4`, `ua_family` the host's good traffic never brought); empty unless `anomalies.signal` (see [Anomalies](anomalies.md#in-rules)) |
| `body` | `type`, `length`, `fields`, `field_count`, `files`, `depth`, `part_headers`, `complete`, `text`, `sqli`, `xss` (see below) |

`client.lookups` holds a map per service with a lookup, such as
`client.lookups.abuseipdb.score` or
`client.lookups.greynoise.classification`: its fields, `known` and `found`
(see [Lookups](sigma-rules.md#lookups)).

`body.type` is `form`, `multipart`, `json`, `xml`, `text`, `other`, or `""`
without a body. `body.length` is -1 without Content-Length. `body.fields`
holds form field names, JSON keys or XML elements, the first 32. Rules see
the first `limits.buffer_body` bytes (64 KiB); see
[Request bodies](request-bodies.md#request-bodies).

`body.text` is the start of the body as text, as the upstream reads it:
decompressed where Content-Encoding says gzip or deflate, a form's
decoded (an escape that is none left as it is), JSON's `\u` escapes not.
It is at most 4 KB and no more than `limits.buffer_body`, empty with 0.
It is for CEL rules alone; Sigma rules have no field for it.

A login's password is in `body.text`, so tempeh keeps it nowhere: not in
the decision, the event log, log shipping or the dashboard. A rule's error
leaves out CEL's message, which could quote it ([Fail-open](running-it-for-real.md#fail-open)).
`rate.by` cannot read it, in no spelling (`.body.text` in a comprehension
included): a rate keeps its keys. The rule tester has it for a request
pasted with its body (4 KB, whatever the buffer), not for the decisions it
replays, and says so when a rule reads it.


**Base64 padding.** `req.bad_base64` names the path, query values, cookies
and headers that hold Base64 (16 characters or more) with more than two
`=`, or with `=` that leave the length short of a multiple of four. No
encoder writes that; Java's AVX-512 decoder overflows on it
(CVE-2026-114938, Java4Shell), and the default rule `base64-bad-padding`
blocks it. Body values are not checked: patch, or run Java with
`-XX:-UseBASE64Intrinsics`.

**Networks and lists.** `client.asn`, `client.as_org` and `client.hosting`
come from `geoip.asn_database`, and `client.feeds` names the
[address lists](sigma-rules.md#address-lists) a client is on. `client.hosting` is a short
list of clouds and hosts: a hint, not a verdict.

**Hosts in rules.** Use `req.host_normalized`, not `req.host`. `req.host` is
the raw header, and a proxy behind tempeh serves `SHOP.example.com:443` like
`shop.example.com`, so a rule comparing `req.host` can be walked around.

**A bonus.** `score` can be negative, to make up for points elsewhere, as
for `client.country in ["DE", "AT", "CH"]`. It lowers the score only: a rule
with `action: block` blocks anyway.

## Counting with rate

`rate` makes a rule match only past a limit, so `when` says what to count
and the action what to do about too many:

```yaml
- id: limit-login
  when: req.method == "POST" && req.path_normalized == "/login"
  rate: {limit: 10, window: 1m}   # by: per client, or any CEL, as req.path
  action: block
```

| Key | What it does | Default |
| --- | --- | --- |
| `limit` | matches past this many, at least 1 | required |
| `window` | over this long, 1s to 24h | `1m` |
| `by` | a CEL expression to count per, such as `req.path` or `client.ip + req.host_normalized` | the client: its IPv4 address, IPv6 /64 or Tor circuit |

Shadow mode and rule tests work as ever. Counts are per worker, and a load
balancer that keeps a client on one worker makes that per client. A rule
counts up to 100 000 keys; one dropped early counts from zero again.

## Exceptions

A rule that is wrong somewhere, and right everywhere else, gets an
exception, by its id: a policy rule, a shipped one included, or a Sigma
rule. The quickest is from a decision the rule matched: *except here* in
its trace on the dashboard ([An exception from a decision](built-in-dashboard.md#decisions)),
or `tempeh ctl except <id> -when '…' [-note …]`, with `-test` to see first
what it would take and `-rm` to take it out. Those go into tempeh.yaml
where the dashboard writes it, else into `rule_exceptions.json` in the
data directory (shared over Redis in a cluster). By hand, in tempeh.yaml:

```yaml
rule_exceptions:
  953d460b-f810-420a-97a2-cfca4c98e602:   # Source Code Enumeration Detection by Keyword
    - when: >
        req.host_normalized == "git.example.com"
        && req.path_normalized.matches('[.]git/(info/refs|git-(upload|receive)-pack)$')
      note: our git server
```

`when` is CEL with the variables of a rule's `when`; `note`, up to 200
characters, says why. A rule can have several; the first that holds takes
the match. The decision keeps the match, marked *excepted* with its note,
and it counts nowhere: no score, no hit, no count in the rule's `rate` or
in a Sigma correlation, nothing after the response, no attack. Find those
decisions with `overruled:<rule id>`. The rules page lists a rule's
exceptions and the matches they took, and so does `tempeh ctl rules`.

An exception is narrower than switching the rule off (`rule_modes`, a
Sigma override) and than an [allow rule](how-a-decision-is-made.md#how-a-decision-is-made),
which overrules every rule. Bind it to what a client cannot choose where
you can: anyone can send a path. An exception that reads `resp` is only
for a policy rule of the response phase (a Sigma rule has none). A broken
one stops tempeh.yaml from loading; one for an id no rule has is a
warning. An exception that fails as it is evaluated (a header it reads
left out) does not hold, and the rule keeps watching; on an `allow` rule
it holds, so a client cannot get the trust back by making it fail. The
rule tester judges a rule without its exceptions, and the count of the
matches they took is each worker's own. A correlation over a
rule counts that rule's matches whatever its exceptions say: give the
correlation an exception of its own. One made on the dashboard or with
`ctl except` applies at once, one written by hand on reload, and a rule
in shadow starts its week over either way. With `write_config: on` and a
tempeh.yaml tempeh cannot write, a change is refused (503) rather than
kept in the data directory. An exception kept there for a rule that went
(a SigmaHQ rule retired, say) is a warning at every reload; `tempeh ctl
except <id> -rm -when '…'` takes it out.

## Injection in values

Four lists name what in a request reads as an injection, by
[libinjection](https://github.com/corazawaf/libinjection-go), which parses a
value as a database or a browser would:

| Variable | Names of |
| --- | --- |
| `body.sqli` | form fields and JSON keys whose value is SQL that breaks out of a query |
| `body.xss` | those whose value is active HTML: a script or an event handler, but also `style`, `iframe`, `svg` or a doctype, which can carry one |
| `req.sqli`, `req.xss` | query parameters, likewise |

They hold names, not values, so a decision keeps them: the dashboard shows
*SQL in note* with the body or the query parameters, and `simulate` and the
rule tester read them again.

The rules in `policies/injection.yaml` turn them into points. People write
such values too, in a post about SQL, an editor that saves `style=` or a
video's `iframe`, a webhook with a patch in it, so one request alone is
never blocked for it. With the default thresholds and `scripted-client`'s
15 points, once you enforce them:

| Who | Once | Five times in ten minutes |
| --- | --- | --- |
| a person | SQL 25, HTML 15: nothing | SQL 55: tarpit; HTML 45: nothing |
| a script | SQL 70, HTML 60: tarpit | SQL 100, HTML 90: block |

A request with both counts as one with SQL, so enforce `sql-in-value` and
`html-in-value` together.

All four start in shadow. Before you enforce them, look at what they matched
and make an [exception](#exceptions) where such values are ordinary:

```yaml
rule_exceptions:
  sql-in-value:
    - when: req.path_normalized.startsWith("/admin/posts") && body.sqli == ["content"] && req.sqli == []
      note: posts about databases
```

Compare the whole list, as here: with `"content" in body.sqli`, an attacker
puts a decoy in `content` and the attack in another field. Names carry no
path, so a nested JSON key `content` counts as well.

> [!IMPORTANT]
> This is evidence about a client, not a filter. It catches the scanners and
> the copied attacks, and an attacker who knows it is there gets past: with
> filler in front, or in a form libinjection does not know. The application
> still has to use prepared statements and escape what it prints.

<details>
<summary><strong>What is looked at, and what is not</strong></summary>

- Values of forms, of multipart fields and of strings in JSON, and the names
  themselves. Not files, XML, plain text, gRPC, headers or the path.
- The first 4 KB of a value, the first 32 KiB of all names and values, within
  `limits.buffer_body`. Compressed bodies are read decompressed.
- A query's and a form's values decoded once, and once more if escapes are
  left. A value inside another (JSON in a form field) is read as it stands.
- Not the values of fields named like a password (`password`, `pwd`,
  `user[pass]`, `mdp`), nor what JSON nests under one. A password under
  another name (`{"type": "password", "value": …}`) is looked at.
- Nothing while no rule in use reads the lists, with `limits.body.mode: off`,
  or in the rest of a body that broke a limit.
- At most eight names per list. A client that sends JSON as a form has made
  its text a name, and that is kept as in `body.fields` (128 bytes).
- MCP endpoints have the lists too, but the shipped rules leave them out:
  agents send code to tools all day.
- libinjection's pattern of a string, an operator and a string is left out.
  It is a third of the false hits; what it alone finds is short, like `'-'`
  or `'='`.

In our measurements, 0.1 % of the paragraphs of this documentation, 0.5 % of
its Go code's lines and 4 % of its JavaScript's read as SQL.

</details>

## Rules for exploits

`policies/exploits.yaml` blocks the published requests of single
vulnerabilities that are attacked now. A rule knows the requests seen so
far; only the patch closes the hole.

| Rule | What | For |
| --- | --- | --- |
| `iis-cookieless-path` | an ASP.NET cookieless token (`/(S(…))/`) with `..`, an overlong dot or a `%uXXXX` escape in the path | CVE-2026-105519, CVE-2026-142748 |
| `nemesiis-path` | code in the path to an ASP.NET page, or `/.../` in a very long one, without a token | CVE-2026-142748 (NemesIIS) |
| `nextjs-middleware-bypass` | `x-middleware-subrequest` with the middleware's name five times | CVE-2025-29927 |
| `nextjs-server-action-rce` | a server action that loads a Node.js module, or its manifest read through `/_next/data/` | CVE-2026-75604 |
| `react-server-function-rce` | arguments of a React server function that lead to a function of their own, or hide it with escapes or UTF-16 | CVE-2025-55182 (React2Shell) |
| `vite-dev-server-rce` | code in the name of a Vite virtual module | CVE-2026-140097 |
| `drupal-installer-rce` | PHP code or a database named `.php` in Drupal's installer, and the script it leaves | CVE-2026-132165 (Fail2Install) |
| `wp-rocket-rce` | a script reported to WP Rocket as a stylesheet or font, or run from its cache | CVE-2026-125812 |
| `meta-box-form-takeover` | a registration form for administrators, sent through the form of Meta Box for WordPress | CVE-2026-13355 |
| `cf7-dnd-upload-script` | a script uploaded through Drag and Drop Multiple File Upload for Contact Form 7 | CVE-2026-5718 |
| `ninja-forms-upload-script` | a script uploaded through Ninja Forms, or a picture it is to save as one | CVE-2026-0740 |
| `pearcmd-include` | PEAR's command line given to a PHP script that includes files | CVE-2022-47945 and others |
| `vbulletin-object-injection` | a PHP object in the settings of a vBulletin attachment | CVE-2026-137330 (vBulletin2Shell) |
| `viewstate-gadget` | an object that runs code in the `__VIEWSTATE` of an ASP.NET page | CVE-2026-142119 (ONLYOFFICE Workspace) |
| `geoserver-service-alias` | GeoServer asked for `x/WFS`, or to include a file | CVE-2026-129243, CVE-2026-120705 |
| `grafana-public-redirect` | a climb and a backslash behind Grafana's `/public/` | CVE-2025-4123 |
| `webmin-login-injection` | two names in one at Webmin's sign-in | CVE-2026-156569 |
| `artifactory-token-bypass` | JFrog Artifactory's token endpoint with a slash behind it, not signed in | CVE-2026-42018 |
| `known-backdoor` | the command headers of webshells on Citrix NetScaler, the `/_sw_rpc` endpoint planted on Vite servers, the NemesIIS loader in IIS | |
| `java4shell-poc-ua` | the public exploits' User-Agent `java4shell-…` | CVE-2026-114938 |

The requests are described after the
[Emerging Threats Open](https://rules.emergingthreats.net/open/) rules and the
[Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) of
December 2026 and the write-ups named at each rule. An old ASP.NET site that
keeps its session in the path or a table in `__VIEWSTATE` is left alone, and so
is whoever writes an article about one of these.

The two for uploads and the one for Grafana do not report the address, as an
ordinary person may send such a request. Rules on a body read `body.text`, the
first 4 KB, and a payload behind that passes.

Before you turn one off for a false positive, make an
[exception](#exceptions) for the path it is wrong on.

## CEL functions

Available extensions:

- strings (`lowerAscii`, `split`, …);
- regex `matches` (RE2 syntax);
- lists and sets;
- network: `cidr("10.0.0.0/8").containsIP(req.ip)`.

---

