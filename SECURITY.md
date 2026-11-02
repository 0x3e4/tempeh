# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Tempeh, please report it
**privately** through GitHub:

**[Report a vulnerability](https://github.com/0x3e4/tempeh/security/advisories/new)**

Do **not** open a public GitHub issue, pull request, or discussion thread for
security reports. Premature disclosure may put users at risk before a fix is
available.

### What to include

A useful report contains:

- A description of the vulnerability and its potential impact
- The affected component (edge proxy, rule engine, challenges, dashboard, admin
  API, cluster sharing, kernel enforcer) and version (shown in the dashboard's
  header, by `tempeh version`, or by `GET /v1/status`)
- The relevant parts of your `tempeh.yaml`, with secrets removed
- Steps to reproduce, ideally a minimal proof of concept
- Your assessment of severity (a CVSS vector is welcome but not required)
- Whether the vulnerability is already public or known to be exploited
- How you would like to be credited in the eventual advisory (or anonymous)

### What to expect

- **Acknowledgement** within 3 business days
- **Initial triage** (severity, affected versions, scope) within 7 business days
- **Status updates** at least every 14 days while the report is open
- A **GitHub Security Advisory** published in this repository once a fix is available

Disclosure is coordinated with the reporter. Typical embargo windows are
30 to 90 days from triage, longer if a fix requires upstream coordination.
Critical issues with active exploitation may be disclosed faster after a fix
is shipped.

## Supported Versions

Security fixes are issued **only for the latest released major.minor line**.
There are no backports to older minors, and no extended support for older
majors, not even for critical vulnerabilities. To stay protected, keep running
the most recent release.

| Version              | Supported |
|----------------------|-----------|
| Latest `X.Y.*`       | yes       |
| Any older `X.Y.*`    | no        |

Container images are built from source. Build from a release tag (e.g.
`v1.0.0`) and move to the next tag when a new release ships. `main` moves with
development and is **not** a supported channel for production.

## Scope

In scope:

- The edge proxy: request and body handling, TLS, the connection to the
  upstream, and anything that can crash or exhaust it
- A way past a control that is enforcing: a request a rule in `enforce` should
  match by its own terms but doesn't, a forged clearance cookie, a claim of a
  verified bot that passes without being one
- The admin API and the dashboard, including their authentication, the
  protection of dashboard actions, and the rendering of attacker-controlled
  text from requests
- Redaction: secrets or account names reaching the event log, log shipping or
  alerts
- Sharing between workers, through the data volume or Redis
- The kernel enforcer (`tempeh enforce`)
- The `Dockerfile`, `compose.yml.example`, `setup.sh` and the shipped defaults in
  `deploy/tempeh.yaml` and `policies/`

Out of scope:

- Vulnerabilities in what Tempeh builds on or reads, such as SigmaHQ rules, CEL,
  GeoIP databases, address lists, Apprise, Redis or Valkey, nginx, Traefik or
  Caddy. Report those to the respective project
- A bot that gets through because its score stays low. Scoring is a judgement
  and not a guarantee, and detections that could be better are welcome as
  ordinary issues
- Self-XSS, missing security headers without a concrete exploit path, and
  social-engineering reports targeting maintainers
- Issues that require the admin token, access to a dashboard with actions on,
  or write access to the configuration, policies or data volume. Tempeh trusts
  its configured operator by design
- An admin API or dashboard exposed to the internet without authentication in
  front of it. The documentation says not to do this

## Safe Harbor

Good-faith security research conducted under this policy is authorized. We
will not pursue legal action against researchers who:

- Report privately as described above
- Test against their own installation, or one they have permission to test
- Avoid privacy violations, service disruption, and data destruction
- Do not access or modify data beyond what is needed to demonstrate the issue
- Give us reasonable time to fix before any public disclosure
