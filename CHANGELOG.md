# Changelog

All notable changes to Tempeh will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Bot management: the dashboard's *bots* page, `/v1/bots` and
  `tempeh ctl bots` allow verified bots, allow only them, challenge or block
  a whole category (search engines, AI crawlers, SEO crawlers, tools, ...),
  kept in `bots.json` and shared by all workers. The page lists the bots
  that came with their verified and unverified requests.
- `client.bot_score`: how likely a request is automated, 0 to 100, for
  rules, the trace and `tempeh ctl why`; the bots page shows the requests by
  score band.
- Dashboard pages: overview, bots, rules, bans and settings. The header keeps the
  pages and two icons; the time window and the host picker sit on the
  overview, the version and the status on settings.
- The protection shield: a gold rim while tempeh enforces, red while it
  doesn't, filled while everyone is challenged. Its menu says what is in
  effect and what each choice does.
- Routes to other upstreams from the dashboard (*Settings* → *Upstreams*),
  `/v1/routes` and `tempeh ctl routes`, kept in `routes.json` and shared by
  all workers. The hosts list says where each name goes: the local proxy or
  a route's upstream.
- Change the hosts served without a restart: the dashboard's *Hosts* section
  `/v1/hosts` and `tempeh ctl hosts` add and remove names, kept in `hosts.json` and shared by
  all workers; a reload takes up `hosts` from tempeh.yaml.
- *Hosts not served* in the dashboard: the names tempeh refused because they
  are not in `hosts`, busiest first, with a `hosts:` line to copy. The footer
  lists the names served.

### Changed

- A host not in `hosts` gets the *page not found* page in a browser instead
  of a line of text.
- `hosts` and `routes` in tempeh.yaml are taken up by a reload; they needed a
  restart.

### Fixed

- Dashboard actions failed behind a proxy that renames Host, and when the
  dashboard itself is behind tempeh: its action header is now
  `Tempeh-Action`, which tempeh's edge doesn't drop like the client's
  `X-Tempeh-*` headers.

- A request for a host not in `hosts` no longer adds to the client's
  reputation, so a missing name can't get a visitor blocked on the sites that
  are served. Such hosts no longer take the per-host stats slots either.

## [0.8.0] - 2026-11-02

The first release, under the MIT License. Everything below is new.

### Added

**Identity**

- JA4 TLS fingerprints from the raw ClientHello, header-set hashes, a TCP
  stack fingerprint, and a check that the User-Agent fits all of them.
- Verification of crawlers and AI agents against their published address
  lists, reverse DNS and Web Bot Auth signatures.
- Client signals that are hard to fake: header order, round trips and return
  visits.
- Countries from a proxy header or a GeoIP database, and networks from an ASN
  database, as `client.country`, `client.asn`, `client.as_org` and
  `client.hosting`. `tempeh geoip sync` downloads both.
- Address lists such as Spamhaus DROP or the Tor exits, as `client.feeds`,
  refreshed on a schedule. The last good copy stays when a download fails.

**Decisions**

- Risk scoring with CEL policies and SigmaHQ rules, 37 default policies, and
  scores below zero for a bonus instead of an allowlist entry.
- Allow, challenge, tarpit and block, each with a recorded reason.
- Proof-of-work challenges, a wait for browsers without JavaScript, and
  clearance cookies bound to the client. Challenge, blocked and error pages
  wear the site's look.
- Rate limits in any rule: `rate: {limit: 10, window: 1m}`, per client or per
  a CEL expression.
- Credential stuffing protection across accounts, clients and swarms, before
  the upstream hashes a password. Accounts are kept as pseudonyms, and the
  default rules start in shadow mode.
- Swarms: scrapers that spread over many addresses are seen and banned as one.
- Costs: what each route costs the upstream, as a signal for rules.
- Checks of their own for MCP endpoints, robots.txt enforcement for crawlers,
  and inspection of request bodies while they stream.
- Shadow mode, per-rule modes, `simulate` replays and `sigma test` dry runs.
- Bypass and under attack, for one host or all of them, from the dashboard or
  `tempeh ctl`. Both end by themselves.

**Running it**

- Reverse proxy mode with routes to external upstreams, per-site TLS
  certificates picked by SNI, and `upstream_tls_verify` for upstreams with
  expired or self-signed certificates.
- Auth requests for nginx `auth_request`, Traefik `forwardAuth` and Caddy
  `forward_auth`.
- `hosts`: the names tempeh serves. Others get 421 instead of reaching the
  upstream's default site.
- Several workers without downtime through a shared data volume, or across
  hosts through Redis or Valkey.
- Kernel blocking with nftables through a separate `tempeh enforce` container.
- Alerts through Apprise, and log shipping to syslog, GELF, Loki and JSON-lines
  collectors.

**Reporting**

- A built-in dashboard: traffic, decisions with their trace, top lists, swarms,
  routes, logins, bans and an editor for the pages.
- Filters by client, rule, country, network and path, with what the matching
  decisions add up to: busiest paths, rules, user agents and responses.
- Actions on the dashboard behind `dashboard.actions`: rule modes, bans,
  forgive, always allow, policies, Sigma rules, bypass and under attack.
- Statistics kept per day for good, and *Saved*: what tempeh kept from the
  upstream.
- Prometheus metrics, a provisioned Grafana dashboard, a JSON stats API and a
  JSONL decision log.

[Unreleased]: https://github.com/0x3e4/tempeh/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/0x3e4/tempeh/releases/tag/v0.8.0
