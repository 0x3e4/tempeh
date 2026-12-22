<p align="center"><img width="120" src="./docs/logo.svg" alt="Tempeh logo" /></p>

# Tempeh

> A self-hosted security gateway that knows who it is talking to. tempeh sits in front of your reverse proxy, recognises clients by their TLS fingerprint, behaviour and reputation, scores every request with CEL policies and Sigma rules, and drops repeat offenders in the Linux kernel.

For every request tempeh decides whether to **allow**, **challenge**, **slow down (tarpit)** or **block** it, and it records why. One static Go binary sits between the internet and nginx, Caddy or Traefik. Nothing leaves your host.

[![Sponsor](https://img.shields.io/badge/sponsor-Ko--fi-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/0x3e4)
![Version](https://img.shields.io/badge/version-0.50.1-informational)
![License](https://img.shields.io/badge/license-MIT-green)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![CEL](https://img.shields.io/badge/policies-CEL-4285F4?logo=google&logoColor=white)
![Sigma](https://img.shields.io/badge/detections-Sigma-4B32C3)
![JA4](https://img.shields.io/badge/fingerprint-JA4-2E7D32)
![nftables](https://img.shields.io/badge/kernel-nftables-FCC624?logo=linux&logoColor=black)
![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?logo=prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?logo=grafana&logoColor=white)
![Apprise](https://img.shields.io/badge/alerts-Apprise-6E40C9)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)


<p align="center">
  <img src="./docs/dashboard.png" alt="Tempeh's built-in dashboard: the overview with figures for the window, the traffic chart and a world map of where the requests come from" width="100%" />
</p>

## Start here

| | |
| --- | --- |
| [What tempeh does](docs/index.md#highlights) | the highlights, in four short tables |
| [Quick start](docs/quick-start.md) | install it, start it, check that it decides as it should |
| [Configuration](docs/configuration.md) | tempeh.yaml, key by key |
| [How a decision is made](docs/how-a-decision-is-made.md) | from a request to allow, challenge, tarpit or block |

The documentation lives in [docs/](docs/index.md), a page per topic. The
same pages are a site of their own (`scripts/docs.sh serve`), and the
dashboard serves them under `docs/`.

## Documentation

**Get started:** [Architecture](docs/architecture.md), [Quick start](docs/quick-start.md), [Configuration](docs/configuration.md), [Running it for real](docs/running-it-for-real.md)

**Deploy:** [Behind your reverse proxy](docs/behind-your-reverse-proxy.md), [Behind a CDN](docs/behind-a-cdn.md), [Routes and backends](docs/routes-and-backends.md), [Network](docs/network.md), [Auth requests](docs/auth-requests-nginx-traefik-caddy.md), [Several workers](docs/several-workers-updates-without-downtime.md), [Several hosts](docs/several-hosts-redis.md), [Onion services](docs/onion-services-tor.md), [Post-quantum TLS](docs/post-quantum.md), [Network errors](docs/network-errors.md), [Kernel blocking](docs/kernel-blocking.md)

**Detection:** [How a decision is made](docs/how-a-decision-is-made.md), [Policies (CEL)](docs/policies-cel.md), [Subscribing to rules](docs/subscribing-to-rules.md), [Sigma rules](docs/sigma-rules.md), [Request bodies](docs/request-bodies.md), [Client signals](docs/client-signals.md), [Swarms](docs/swarms.md), [Anomalies](docs/anomalies.md), [Attacks](docs/attacks.md), [Logins](docs/logins.md), [Page scripts](docs/page-scripts.md), [Costs](docs/costs.md), [Countries](docs/countries-geoip.md)

**Bots and AI:** [AI bots and agents](docs/ai-bots-and-agents.md), [Markdown for agents](docs/markdown-for-agents.md), [Search for agents](docs/search-for-agents.md), [Bot management](docs/bot-management.md), [MCP servers](docs/mcp-servers.md), [APIs (OpenAPI)](docs/apis-openapi.md)

**Visitors:** [Challenges](docs/challenges.md), [Waiting room](docs/waiting-room.md), [Caching](docs/caching.md), [Pages](docs/pages.md), [Sharing a decision](docs/sharing-a-decision.md)

**Operations:** [Dashboard](docs/built-in-dashboard.md), [Changing things from the dashboard](docs/changing-things-from-the-dashboard.md), [Backup and restore](docs/backup-and-restore.md), [Signing in and roles](docs/signing-in-and-roles.md), [MCP access](docs/mcp-access-to-tempeh.md), [Reporting and Grafana](docs/reporting-and-grafana.md), [Alerts](docs/alerts-apprise.md), [Log shipping](docs/log-shipping-syslog-gelf-loki.md), [Privacy](docs/privacy.md), [CLI](docs/cli.md)

**Project:** [Project layout](docs/project-layout.md), [Development](docs/development.md), [Tech stack](docs/tech-stack.md), [Releases and security](docs/releases-and-security.md), [Licenses](docs/licenses.md), [Support](docs/support.md)

## License

MIT; see [Licenses](docs/licenses.md) for what tempeh bundles. What changed
and when is in the [changelog](CHANGELOG.md).
