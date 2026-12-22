# Request bodies

tempeh checks the shape of every request body: its size, its fields and
files, how deep it nests and which names it uses. It reads the first
`limits.buffer_body` bytes (64 KiB) of a body before the rules run, and
inspects the rest while it streams to the upstream. Form
(`application/x-www-form-urlencoded`), multipart, JSON and XML bodies are
parsed as they go.

What is checked does not depend on the application behind tempeh, the HTTP
version (1.1 or 2), or whether the client sent a Content-Length. A gRPC
call, where `network.grpc` is on, is the one body not read ahead: the
rules judge it again as its first messages come ([Network](network.md#what-the-rules-see)).

```yaml
limits:
  body:
    mode: enforce               # shadow: record only; off: no inspection
    max_size: 100M              # the whole body; 0 (the default): no limit
    hosts:
      files.example.com: {max_files: 1000}
```

| Limit (`limits.body`) | Default | Against |
|---|---|---|
| `mode` | `enforce` | `shadow` records violations without blocking, `off` skips inspection |
| `max_size` | off | bodies larger than you accept, also chunked ones |
| `max_form_size` | 16 MiB | form data a backend keeps in memory: the whole urlencoded body, multipart values (not file contents) |
| `max_fields` | 5000 | forms with absurd numbers of fields (hash flooding, parser memory); file parts count too |
| `max_files` | 100 | multipart file parts, empty ones included |
| `max_depth` | 16 | `a[b][c]...` nesting in form field names |
| `max_part_headers` | 8 | header lines per multipart part, and 16 KiB per header block |
| `max_nesting` | 128 | deeply nested JSON and XML (parser recursion, stack exhaustion) |
| `allow_xml_dtd` | false | `<!DOCTYPE` and `<!ENTITY` in XML: XXE and entity expansion |
| `deny_fields` | `PHP_SESSION_UPLOAD_PROGRESS`, `__proto__` | names never accepted: form fields and their `[ ]` or `.` segments, JSON keys at any level, XML elements |

A limit set to 0 is off. `deny_fields` matches names without regard to
case, and replaces the list: keep `PHP_SESSION_UPLOAD_PROGRESS` in yours.

Against PHP2Shell (CVE-2026-109618, CVE-2026-109619), two default rules
go with it. `php-session-id-in-upload` blocks `PHPSESSID` sent as a part
of an upload, and `php-session-id-malformed` a `PHPSESSID` cookie or query
value PHP never issues (NUL, `%00`, more than 256 characters).

### What a body violation does

A body is cut off, not just logged. A violation in the first 64 KiB blocks
the request before it is forwarded. Later in the stream, tempeh ends the
body with an error: the upstream request is aborted, and the client gets
403. Either way the upstream never receives the offending part. Behind a
proxy that buffers request bodies (nginx does by default), the application
never sees the request at all.

With `mode: shadow`, violations are recorded (`tempeh ctl events -action
shadow`) and nothing is blocked. A violation shows up as the rule
`limits.body.<limit>` in `tempeh ctl why`, the dashboard and the stats. The
request's body summary shows type, fields, nesting and whether it was
inspected to the end.

### How bodies are parsed

tempeh parses bodies as leniently as the backend does:

- Multipart bodies are read the way PHP reads them: a boundary at the
  start of any line, with or without CR, quoted parameters with
  backslash escapes, parts after the closing boundary. The empty line
  that ends a part's headers starts a line too, so a part cannot hide
  behind one without headers. Header names are compared in ASCII, as
  PHP does: `Content-Diſposition` is another header, not the one PHP
  reads.
- The type is read up to the first character a media type cannot hold
  (`;`, `,`, space, tab, any other whitespace), as backends that trim
  the header read it: `application/xml<TAB>;x` is inspected as XML.
  Leading whitespace of any kind is skipped.
- Any `multipart/` type is inspected as a form: Spring, Tomcat and
  Python parse `multipart/mixed` as one too.
- A multipart boundary that PHP and other parsers read differently is
  refused (`multipart_boundary`), because tempeh could not know which
  parts the backend sees. That is a second `boundary=`, a boundary PHP
  misses or reads from another parameter, a space PHP keeps at either
  end, or a character RFC 2046 keeps out of boundaries (`%22` in a
  quoted one is a quote to Werkzeug, and so another boundary). So is an
  empty boundary, a `boundary*` (RFC 2231, decoded by Werkzeug and Go
  only), and an unquoted one with more than a token holds: `Xy Z` is
  `Xy` to Werkzeug. So is a line that starts with the boundary and goes on
  (`--XyZjunk`, `--XyZ ` with a trailing space): PHP skips it, Go and
  others read the line before as content. And so is a boundary anywhere
  but right after a line break: PHP cuts a line at 5120 bytes and
  Werkzeug takes a CR alone, or nothing in the preamble, before one.
  A part that began with `\r\n` must end with it too: Go and busboy
  read on past a boundary after `\n` alone. This is stricter than
  PHP, by design.
- Up to the closing boundary, a part's header lines are refused
  (`multipart_header`) where the parsers read them apart: a CR alone or
  a NUL in a line, lines that end differently (`\n` and `\r\n`), a
  line longer than 4 KB, one folded or without a colon, a header name
  with white space or any byte no token holds (`Content-Disposition :`,
  which Werkzeug strips), two Content-Disposition or
  Content-Type headers, and in `multipart/form-data` a part without
  Content-Disposition. After it only PHP reads on, and tempeh as PHP.
- A part that PHP, Go, busboy or Werkzeug would name differently is
  refused (`multipart_disposition`): `name*` in any form (RFC 2231,
  read by Werkzeug in any charset and by Go), a `name` or `filename`
  given twice (busboy takes the first, PHP the last), a parameter name
  with white space, `"`, `;` or any other byte no token holds (PHP
  reads a quoted `;` there as part of the name), a `"` in a value that
  the parsers end apart (`x=a"b;name=c"`, `x="a\\"`), white space after
  a `=` (no parameter to Werkzeug), or a name Go reads otherwise
  (`name='x'`).
- A part counts as a file where any of them takes it for one: with
  `filename*` (a value to PHP), or of type `application/octet-stream`
  (busboy). An empty `filename=""`, which browsers send for an empty
  file input, passes; Go and busboy keep it as a value, so its content
  counts as form data too, as does a part whose `filename*` is empty,
  which Go takes over `filename`.
- A request with two Content-Type headers is blocked, as a server that
  joins them hands the app another type.
- A body is inspected as JSON where Laravel reads it so: `/json` or
  `+json` anywhere in its Content-Type (`text/plain; a=/json`). A form,
  upload or XML whose Content-Type also names JSON is refused
  (`content_type`) when its body starts as a JSON object or array, the
  only JSON Laravel finds keys in, as PHP and others read it as the form.
  A compressed body counts as sent and decompressed, as a server in
  front of PHP may hand it on.
  An upload such as `multipart/related; type="application/json"` is
  inspected as one.
- A field name's leading spaces, which PHP drops, never push the name
  out of what rules see in `body.fields`.
- JSON keys are matched decoded (`__proto__`).
- JSON and XML with NUL bytes (UTF-16, UTF-32) are refused
  (`json_encoding`, `xml_encoding`), because they could not be inspected.

<details>
<summary>Why UTF-16 bodies are refused</summary>

Jackson reads UTF-16 JSON without being told. A character such as `Ģ`
(`22 01` in UTF-16) would end a string early for a byte scanner and hide
every key after it.

</details>

### Compressed request bodies

gzip and deflate bodies are decompressed for inspection, up to `max_size`
and at least 64 MiB. Express, for one, decompresses request bodies by
default. Other encodings of form, JSON or XML bodies are refused.

Brotli bodies of any type are blocked by the default rule
`brotli-request-body`. Browsers send none, and a crafted one overflows the
Brotli decoder in apps that decompress it (CVE-2026-111497, Broccoli2Shell:
Node.js, Bun, Envoy, Python).

A body that grows to more than 100 times its compressed size (past the
first MiB) is a decompression bomb and refused (`limits.body.compression`).
Forms, JSON and XML compress some 5 to 20 times.

### Body limits per host

`limits.body.hosts` overrides any limit for a host or `*.domain`, for
example more files for a file-sharing app. An override starts from the
limits for all hosts and changes the keys it names. Limits take effect on
reload.

### Rules on body fields

Rules see the body too: `body.*` in CEL, `body.field` and others in Sigma.
For example:

```yaml
# a rule of your own, uploaded with `tempeh ctl sigma add`
title: Sign-up that sets the admin flag (mass assignment)
id: signup-admin-flag
status: test
level: high
logsource: {product: tempeh}
detection:
  sel:
    cs-method: POST
    cs-uri-stem|endswith: /api/register
    body.field: [is_admin, isAdmin, role]
  condition: sel
```

Sigma rules match field names (`body.field`) in the first 64 KiB. CEL
rules also read values in `body.text`, the start of the body as text (a
form's decoded, a compressed body inflated), which tempeh keeps nowhere
([Policy variables](policies-cel.md#policy-variables)). `body.sqli` and
`body.xss` name the fields whose values read as SQL or as active HTML
([Injection in values](policies-cel.md#injection-in-values)).

The limits above cover the whole body.

## Responses that leak a session

`limits.session_cookies` (default `[PHPSESSID]`) lists cookies that must hold
a session id. A response that sets one of them to anything else (other
characters than letters, digits, `,` and `-`, or more than 256) is
withheld:

- the client gets 502;
- the client's reputation reaches the block threshold;
- the audit log records it.

PHP2Shell (CVE-2026-109618/109619) leaks process memory exactly that way,
URL-encoded into `PHPSESSID`, which is what makes its code execution
reliable.

tempeh also removes `Alt-Svc` from upstream responses. The application
does not know the public endpoint, and an alternative service it announces
(HTTP/3 on another port, say) would take clients past tempeh.

---

