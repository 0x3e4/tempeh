<p align="center"><img width="120" src="./docs/logo.svg" alt="Tempeh logo" /></p>

# Tempeh

> Self-hosted security gateway that knows who it is talking to: TLS fingerprints, behaviour and reputation in front of your reverse proxy, with every decision explained.

**[Quick start](#quick-start-docker-compose)** · **[Documentation](docs/index.md)** · [Highlights](#highlights) · [How tempeh compares](#how-tempeh-compares) · [Changelog](CHANGELOG.md)

tempeh sits between the internet and nginx, Caddy or Traefik. It recognises clients by their TLS fingerprint (JA4), behaviour and reputation, scores every request with CEL policies and Sigma rules, and decides whether to **allow**, **challenge**, **slow down (tarpit)** or **block** it. Repeat offenders can be dropped in the Linux kernel. It is one static Go binary, with no account, no cloud service and no telemetry.

> [!NOTE]
> **Not a payload filter.** tempeh judges who is asking and how they behave. SQL injection or a script in a form, JSON or query value is a sign that adds to the score once you enforce its rules, not something it filters; [the comparison](#how-tempeh-compares) names tools that are one.

[![Sponsor](https://img.shields.io/badge/sponsor-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/0x3e4)
![Version](https://img.shields.io/badge/version-0.55.0-informational)
![License](https://img.shields.io/badge/license-MIT-green)
[![findings](https://img.shields.io/endpoint?url=https%3A%2F%2Fdemo.hecate.pw%2Fapi%2Fv1%2Fscans%2Ftargets%2Fhttps%253A%252F%252Fgithub.com%252F0x3e4%252Ftempeh%2Fshield)](https://demo.hecate.pw/scans/targets/https%3A%2F%2Fgithub.com%2F0x3e4%2Ftempeh)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![CEL](https://img.shields.io/badge/policies-CEL-4285F4?logo=google&logoColor=white)
![Sigma](https://img.shields.io/badge/detections-Sigma-4B32C3)
![JA4](https://img.shields.io/badge/fingerprint-JA4-2E7D32)
![nftables](https://img.shields.io/badge/kernel-nftables-FCC624?logo=linux&logoColor=black)
![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?logo=prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?logo=grafana&logoColor=white)
![Apprise](https://img.shields.io/badge/alerts-Apprise-6E40C9)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

---

<p align="center">
  <img src="./docs/dashboard.png" alt="Tempeh's built-in dashboard: the overview with figures for the window, the traffic chart and a world map of where the requests come from" width="100%" />
</p>

<details>
<summary><strong>More screenshots</strong>: decisions, top lists, swarms, page editor, error pages</summary>

<br/>

<table>
  <tr>
    <td width="50%"><img src="./docs/dashboard-decisions.png" alt="The decisions, with one opened: the client, its fingerprints and why it was blocked" /></td>
    <td width="50%"><img src="./docs/dashboard-top.png" alt="Top lists: blocked clients and paths, the rules that matched, hosts and the busiest clients" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Decisions, each explained</sub></td>
    <td align="center"><sub>Top clients, paths and rules</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="./docs/dashboard-swarms.png" alt="Swarms: clients that look alike, with how they spread over the site and how many were refused" /></td>
    <td width="50%"><img src="./docs/dashboard-pages.png" alt="The page editor: the texts of the challenge page next to its preview" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Swarms of clients that look alike</sub></td>
    <td align="center"><sub>Editor for challenge and error pages</sub></td>
  </tr>
</table>

<p align="center">
  <img src="./docs/pages-templates.png" alt="Two layouts of the 404 page, both with a contact card" width="100%" /><br/>
  <sub>Error pages in your site's look</sub>
</p>

</details>

---

## Table of contents

- [Quick start (Docker Compose)](#quick-start-docker-compose)
- [Architecture](#architecture)
- [Highlights](#highlights)
- [How tempeh compares](#how-tempeh-compares)
- [Documentation](#documentation)
- [Development](#development)
- [License](#license)
- [Support](#support)

---

## Quick start (Docker Compose)

You need Docker with Docker Compose. Kernel blocking also needs a Linux host.

**Try it** with a demo site behind it:

```sh
# 1. Get tempeh and start the example stack: HAProxy, two workers, a demo site
git clone https://github.com/0x3e4/tempeh.git
cd tempeh
cp compose.yml.example compose.yml
docker compose up -d --build

# 2. Send normal and malicious requests
scripts/demo.sh

# 3. See what it decided, and why
docker compose exec tempeh-a tempeh ctl events
docker compose exec tempeh-a tempeh ctl why <request-id>
```

**Set it up for your own sites** with the assistant. It asks a few questions, each with a default, writes `compose.yml`, `config/` and `.env`, and prints the next steps for your answers. If you tried the example here, remove it and its data first, with `docker compose down -v`.

```sh
./setup.sh
docker compose up -d --build
```

This builds the image from the checkout. For a [ready-made one](docs/releases-and-security.md#images), answer the question *Image* with `ghcr.io/0x3e4/tempeh:latest`.

The dashboard is off until you turn it on: the assistant asks about it, and [Dashboard](docs/built-in-dashboard.md) has the settings.

### Default endpoints

Those of the example stack. The assistant suggests ports 80 and 443 instead.

| Service | URL |
| --- | --- |
| tempeh, HTTP | <http://localhost:8080> |
| tempeh, HTTPS (self-signed) | <https://localhost:8443> |
| Health check (this host only) | <http://127.0.0.1:9000/healthz> |

### Where it goes

| Your setup | Read |
| --- | --- |
| tempeh takes the traffic first, your proxy comes after it | [In front of your reverse proxy](docs/quick-start.md#in-front-of-your-reverse-proxy) |
| Your proxy stays the entry point | [Behind your reverse proxy](docs/behind-your-reverse-proxy.md) |
| Your proxy only asks tempeh about each request | [Auth requests](docs/auth-requests-nginx-traefik-caddy.md) for nginx, Traefik and Caddy |
| Cloudflare, CloudFront, Fastly or Bunny in front | [Behind a CDN](docs/behind-a-cdn.md) |

Behind a proxy, or asked by one, tempeh gets JA4 only if the proxy passes it on, and kernel blocking doesn't work. Before it faces the internet, go through [Running it for real](docs/running-it-for-real.md). New rules can start in shadow mode, where they only record what they would have done.

---

## Architecture

```mermaid
flowchart LR
    Client([Clients])

    subgraph Kernel["Linux kernel · nftables"]
        NFT["inet tempeh<br/>drop sets, expiring"]
    end

    subgraph Tempeh["tempeh · Go · :8080 / :8443"]
        Edge["Edge<br/>TLS · JA4 capture · limits"]
        Engine["Engine<br/>identity · counters · bans<br/>CEL + Sigma · score"]
        Admin["Admin API :9000"]
    end

    Enforcer["tempeh enforce<br/>CAP_NET_ADMIN"]
    Proxy["nginx / Caddy / Traefik"]
    Services[("Your services")]
    Events[("events.jsonl<br/>SIEM · simulate")]
    Monitoring["Prometheus + Grafana"]
    Apprise["apprise-api<br/>Discord · ntfy · Matrix · …"]
    Logs["Log systems<br/>syslog · Graylog · Loki · Vector"]
    CLI(["tempeh ctl"])

    Client --> NFT --> Edge --> Engine
    Engine -->|allow / tarpit| Proxy --> Services
    Engine --> Events
    Engine -->|alerts| Apprise
    Engine -->|decisions · audit · logs| Logs
    CLI --> Admin
    Monitoring -->|/metrics · /v1/stats| Admin
    Enforcer -->|long-poll /v1/blocklist| Admin
    Enforcer --> NFT
```

tempeh and the enforcer are the same binary. tempeh itself stays unprivileged; only the enforcer container may change firewall rules.

---

## Highlights

| | |
| --- | --- |
| **[Client identity](docs/client-signals.md)** | JA4 (also over QUIC) is checked against the User-Agent, and rules can read the HTTP/2 fingerprint and the header order. A script with a copied Chrome User-Agent still has its own TLS stack. |
| **[Verified bots and AI agents](docs/ai-bots-and-agents.md)** | Crawler claims are checked by published address lists, reverse DNS and Web Bot Auth. Training, search and user fetches are told apart, and training and search crawlers are held to robots.txt. |
| **[Behaviour and swarms](docs/swarms.md)** | A decaying reputation per client and network, and groups of clients that look alike however many addresses they rotate through. The swarm rules start in shadow. |
| **[Risk scoring](docs/how-a-decision-is-made.md)** | Weak signals add up to a score, so one alone blocks nobody. `tempeh ctl why` lists every rule that matched and its points. |
| **[CEL policies](docs/policies-cel.md) and [Sigma rules](docs/sigma-rules.md)** | 96 policies included, SigmaHQ's web rules kept current, both reloaded without a restart. Rules can also come [by subscription](docs/subscribing-to-rules.md), signed. |
| **[Safe rollout](docs/running-it-for-real.md#when-a-rule-in-shadow-is-ready)** | Shadow mode with a verdict per rule, and `tempeh simulate` to replay recorded traffic against changed rules. |
| **[Logins](docs/logins.md)** | For the login pages you name, credential stuffing is seen across accounts, clients and swarms, and unusual logins are flagged per account. The rules start in shadow. |
| **[Attacks](docs/attacks.md) and [anomalies](docs/anomalies.md)** | Refused requests are gathered into attacks with who, where and how. tempeh learns each host's normal traffic and says when it leaves it. |
| **[Challenges](docs/challenges.md)** | Proof of work that grows with the risk, a wait for browsers without JavaScript, and Privacy Pass, on pages in your site's look and 11 languages. |
| **[Kernel blocking](docs/kernel-blocking.md)** | An optional container drops repeat offenders with nftables before the TCP handshake. Its blocks lapse by themselves if tempeh stops. |
| **[Waiting room](docs/waiting-room.md) and [cache](docs/caching.md)** | Visitors queue in order when a host is full, and public answers come from memory. Both for the hosts you choose. |
| **[APIs](docs/apis-openapi.md) and [MCP servers](docs/mcp-servers.md)** | Requests are checked against your OpenAPI document, and MCP endpoints get checks of their own. |
| **[Routes and backends](docs/routes-and-backends.md)** | Requests go to backends by host, path, method or country, with health checks, failover and [gRPC](docs/network.md#grpc). |
| **[Dashboard](docs/built-in-dashboard.md)** | Built in, with OpenID Connect or your login proxy, roles, a search and an audit log, in English, German, Spanish, French and Chinese. |
| **[MCP access](docs/mcp-access-to-tempeh.md)** | Claude and other MCP clients read what tempeh decided and, where you allow it, ban, challenge or propose changes a person confirms. |
| **[Operations](docs/several-workers-updates-without-downtime.md)** | Several workers with updates without downtime, [backups](docs/backup-and-restore.md), [Prometheus and Grafana](docs/reporting-and-grafana.md), [alerts](docs/alerts-apprise.md) to about 100 services and [log shipping](docs/log-shipping-syslog-gelf-loki.md). |
| **[Privacy](docs/privacy.md)** | Credentials are redacted, only cookie names are kept, and addresses can be pseudonymized. |

The [full list](docs/index.md#highlights) and what tempeh [is not](docs/index.md#what-tempeh-is-not) are in the documentation.

---

## How tempeh compares

Status: December 2026. Corrections welcome: open an issue if something is outdated.

These tools solve different problems. CrowdSec reads logs and shares what it learns with its community, BunkerWeb and SafeLine are web application firewalls, Anubis keeps scrapers out with a challenge, Coraza is a WAF engine to embed, and Cloudflare covers most of this for web traffic as a cloud service. What the table says of them comes only from their official documentation, websites and repositories (read 2026-12-22); tempeh's values were checked against its code. "Not documented" means the official sources say nothing about it. The sources are in **[docs/comparison.md](docs/comparison.md)**.

| | tempeh | CrowdSec | BunkerWeb | SafeLine | Anubis | Coraza + CRS | Cloudflare |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Where it sits | Reverse proxy, or asked by yours | Log engine + bouncers; WAF asked by the web server | Reverse proxy | Reverse proxy | Filter behind your proxy | Library in your proxy | Cloud proxy |
| License | MIT | MIT; paid plans | AGPL-3.0; paid PRO | GPL-3.0; console closed | MIT; paid BotStopper | Apache-2.0 | Proprietary |
| Works without an account | Yes | Yes | Yes | Yes | Yes | Yes | No |
| Fingerprints in rules | JA4, HTTP/2, header order | JA4H, undocumented | Not documented | JA4 | JA4H only | Not documented | JA3, JA4 (Enterprise) |
| Behaviour over time | Reputation per client, network, swarm | Scenarios over many events | Bans after repeated errors | Rate limits, challenge score | Mostly per request | Per transaction | Rate limits; bot score (Enterprise) |
| Rules | CEL, Sigma | YAML, community Hub | ModSecurity, CRS plugins | Built in the UI | YAML with CEL | ModSecurity, CRS plugins | Own language |
| Attack strings in bodies | As points only: libinjection, in shadow at first | Yes, CRS too | Yes, CRS | Yes, own engine | Not documented | Yes, CRS | Yes, CRS from Pro |
| Verified bots | IP lists, reverse DNS, Web Bot Auth | IP lists, reverse DNS | Reverse DNS | IP lists | IP lists, reverse DNS | Plugin (ModSecurity) | IP lists, reverse DNS, Web Bot Auth |
| Challenges | Proof of work, no-JS wait, Privacy Pass | Proof of work, captchas | Proof of work, captchas | Browser check, captcha | Proof of work, no-JS refresh | None | Managed, Turnstile |
| Blocks in the kernel | nftables | nftables, iptables, ipset, pf | Plugin | Not documented | Not documented | Not documented | At its edge |
| Shared threat intelligence | None of its own | **Community blocklist** | BunkerNet | Community IPs | None of its own | None of its own | Whole network |
| Trying rules safely | Shadow mode, traffic replay | Simulation, log replay | Detect mode | Audit mode | Not documented | Detection only | Simulator; log action (Enterprise) |
| Logins | Stuffing across accounts, unusual logins | Brute-force scenarios | Bans after 401/403 | Rate limits, login gate | Not documented | Not documented | Leaked passwords |
| Waiting room / cache | Yes / yes | Not documented | Not documented / yes | Yes / not documented | Not documented | Not documented | Business / yes |
| Dashboard | Built in | Cloud Console only | Self-hosted, optional | Built in | None documented | None | Cloud |
| MCP server | Built in | Official, for writing rules | Official | Official, read-only | Not documented | None found | Official |
| Only in paid plans | Nothing | Full blocklist, more than 500 alerts a month | Single sign-on, load balancer, metrics export | Geo-blocking, log export, load balancer | Own branding | Nothing | CRS, waiting room, bot score, JA4 |
| Started | 2026 | 2020 | 2019 | 2023 | 2025 | 2020 | 2010 |
| Commercial support | None | Yes | With PRO | Paid plans | Paid plans | None found | Paid plans |

What is free and what is paid, with the limits, is in [a table of its own](docs/comparison.md#what-is-free-and-what-is-paid).

Where the others are ahead: the OWASP CRS and SafeLine's engine filter SQL injection, XSS and the like out of bodies, where tempeh only counts what libinjection recognises as points. CrowdSec has a community's threat intelligence and covers SSH, mail and databases too. Cloudflare absorbs floods that would fill your uplink. All of them have been in production for longer, and most sell support. tempeh is a young solo project.

They also go together: tempeh runs behind a CDN, takes the blocklists you subscribe to in CrowdSec's Console as an address list, and leaves the bodies to a WAF in the proxy behind it.

---

## Documentation

The documentation lives in [docs/](docs/index.md), a page per topic. The same pages are a site of their own (`scripts/docs.sh serve`), and the dashboard serves them under `docs/`.

| | |
| --- | --- |
| **Get started** | [Architecture](docs/architecture.md) · [Quick start](docs/quick-start.md) · [Configuration](docs/configuration.md) · [Running it for real](docs/running-it-for-real.md) |
| **Deploy** | [Behind your reverse proxy](docs/behind-your-reverse-proxy.md) · [Behind a CDN](docs/behind-a-cdn.md) · [Routes and backends](docs/routes-and-backends.md) · [Network](docs/network.md) · [Auth requests](docs/auth-requests-nginx-traefik-caddy.md) · [Several workers](docs/several-workers-updates-without-downtime.md) · [Several hosts](docs/several-hosts-redis.md) · [Onion services](docs/onion-services-tor.md) · [Post-quantum TLS](docs/post-quantum.md) · [Network errors](docs/network-errors.md) · [Kernel blocking](docs/kernel-blocking.md) · [Blocking at the CDN](docs/blocking-at-the-cdn.md) |
| **Detection** | [How a decision is made](docs/how-a-decision-is-made.md) · [Policies (CEL)](docs/policies-cel.md) · [Subscribing to rules](docs/subscribing-to-rules.md) · [Sigma rules](docs/sigma-rules.md) · [Request bodies](docs/request-bodies.md) · [Client signals](docs/client-signals.md) · [Swarms](docs/swarms.md) · [Anomalies](docs/anomalies.md) · [Attacks](docs/attacks.md) · [Logins](docs/logins.md) · [Page scripts](docs/page-scripts.md) · [Costs](docs/costs.md) · [Countries](docs/countries-geoip.md) |
| **Bots and AI** | [AI bots and agents](docs/ai-bots-and-agents.md) · [Markdown for agents](docs/markdown-for-agents.md) · [Search for agents](docs/search-for-agents.md) · [Bot management](docs/bot-management.md) · [MCP servers](docs/mcp-servers.md) · [APIs (OpenAPI)](docs/apis-openapi.md) |
| **Visitors** | [Challenges](docs/challenges.md) · [Waiting room](docs/waiting-room.md) · [Caching](docs/caching.md) · [Pages](docs/pages.md) · [Sharing a decision](docs/sharing-a-decision.md) |
| **Operations** | [Dashboard](docs/built-in-dashboard.md) · [Changing things from the dashboard](docs/changing-things-from-the-dashboard.md) · [Backup and restore](docs/backup-and-restore.md) · [Signing in and roles](docs/signing-in-and-roles.md) · [MCP access](docs/mcp-access-to-tempeh.md) · [Reporting and Grafana](docs/reporting-and-grafana.md) · [Alerts](docs/alerts-apprise.md) · [Log shipping](docs/log-shipping-syslog-gelf-loki.md) · [Privacy](docs/privacy.md) · [CLI](docs/cli.md) |
| **Project** | [How tempeh compares](docs/comparison.md) · [Project layout](docs/project-layout.md) · [Development](docs/development.md) · [Tech stack](docs/tech-stack.md) · [Releases and security](docs/releases-and-security.md) · [Licenses](docs/licenses.md) · [Support](docs/support.md) |

---

## Development

```sh
go test -race ./...                                          # unit and integration tests
go run ./cmd/tempeh run -config deploy/tempeh.local.yaml     # run it without Docker
```

[Development](docs/development.md) covers benchmarks, fuzzing and the dashboard's translations, [Project layout](docs/project-layout.md) the packages.

---

## License

MIT, see [LICENSE](LICENSE). What tempeh bundles from others is listed under [Licenses](docs/licenses.md).

## Support

tempeh is built and maintained as a labour of love. If it keeps unwanted traffic away from your services, a small tip keeps the lights on:

<a href="https://ko-fi.com/0x3e4" target="_blank"><img height="36" src="https://storage.ko-fi.com/cdn/kofi1.png" alt="Buy me a coffee on Ko-fi" /></a>

A star on the [GitHub repo](https://github.com/0x3e4/tempeh) is just as welcome, and so are bug reports, pull requests and rules for others to use, see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately, see [SECURITY.md](SECURITY.md).

<br>

<div align="center">
Made with ❤ in Austria
</div>
