# Network errors browsers report

Much of what goes wrong on the way to a site never reaches tempeh: a name
that does not resolve, a certificate a proxy in between swapped, a
connection that was reset or timed out, tempeh or the CDN in front down
for a minute. With Network Error Logging (NEL), browsers that visited the
site report such failures to tempeh, when they can reach it again.

```yaml
nel:
  enabled: true
  # hosts: ["*.example.com"]   # default: every host tempeh serves
  # max_age: 168h              # how long a browser keeps the policy
```

Applied on reload. The reports show on the dashboard under *system* →
*status*, as *Network errors browsers reported*, with how often each kind
of failure was reported for each host in the last 24 hours and the latest
reports.

## How it works

On an HTML answer over HTTPS, tempeh's own pages included, tempeh sends
two headers: `NEL`, the policy (failures only, no successes, no
subdomains), and `Report-To`, a reporting group whose endpoint is
`/.tempeh/reports` on the same origin. A browser keeps the policy for
`max_age` and posts what fails there.

| | |
|---|---|
| Browsers | Chrome, Edge and other Chromium browsers. Firefox and Safari send no reports. |
| Not sent | over plain HTTP (browsers keep a policy only from a secure origin), on answers that are not HTML, and when the upstream sends a `NEL` policy itself (its own wins). A `Report-To` of the upstream's stays beside tempeh's. |
| The endpoint | `POST /.tempeh/reports` with `application/reports+json`, at most 64 KB. It is tempeh's: never forwarded, also with `nel` off (then 404). |
| Kept | a report of the `network-error` kind about a page of the host it was sent to, over HTTPS, no older than a week |

What a report says: when it failed, the page (its path and query), the
kind of failure (`dns.name_not_resolved`, `tcp.reset`,
`tls.cert.name_invalid`, `http.error` and more), the phase, the HTTP
status where there was one, the protocol, how long it took, and the
address the browser reached (tempeh's, or a CDN's). tempeh adds who sent
it and which worker took it.

> [!NOTE]
> With `nel` turned off, browsers that have the policy keep sending
> reports until `max_age` is over. tempeh answers them 404 and keeps
> nothing. A shorter `max_age` ends that sooner.

## What a report is worth

Anyone can send one. A report is the browser's word, so tempeh counts
and shows it and never acts on it: no score, no ban, no alert. It is
bounded too: 50 reports a POST, 30 a minute from one client, the latest
1000 kept.

Reports name pages: the values of query parameters in
`events.redact_query_params` are redacted as in decisions, and with
`privacy.addresses: pseudonymize` the client that sent a report is shown
by its pseudonym.

With [Redis](several-hosts-redis.md#several-hosts-redis), the workers keep
the reports together (`nel:latest`, gone 25 hours after the last), so every
dashboard shows all of them. A report that missed Redis is still shown
by the worker that took it.

`GET /v1/nel` (viewer) returns the settings and what the last 24 hours'
reports say. `tempeh_nel_reports_total` and
`tempeh_nel_reports_refused_total` count, per worker, the reports kept
and those dropped.
