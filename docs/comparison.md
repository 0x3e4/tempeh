# How tempeh compares

Status: December 2026. Corrections welcome: [open an issue](https://github.com/0x3e4/tempeh/issues)
if something is outdated.

This page sets tempeh against four self-hosted projects, a WAF
library with its rule set, and one cloud service, row by row, with a source
for every value. What it says of the others comes only from their official
documentation, websites and repositories, read on 2026-12-22. tempeh's own
values were checked against its code.

*Not documented* means a search of the official sources found nothing. It is
not proof that the feature is missing.

## They solve different problems

**CrowdSec** reads logs of many services, shares what it learns with its
community and blocks through *bouncers*. **BunkerWeb** and **SafeLine** are
web application firewalls as a reverse proxy. **Anubis** keeps scrapers out
with a challenge. **Coraza** is a WAF engine you embed, usually with the
**OWASP Core Rule Set** (CRS); ModSecurity is the older engine for the same
rules. **Cloudflare** covers most of this for web traffic as a service, on its own
network.

tempeh asks first *who* is sending a request: the TLS handshake, the
behaviour over time and whether the client's story adds up. What a request
carries in its body is mostly not its subject.

## Overview

| | tempeh | CrowdSec | BunkerWeb | SafeLine | Anubis | Coraza + CRS | Cloudflare |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **1. Where it sits** | Reverse proxy in front of yours, or asked by it (auth request) | Engine that reads logs, bouncers in proxies and firewalls; its WAF is asked by the web server | Reverse proxy (NGINX) | Reverse proxy (NGINX/Tengine) in containers | Filter between TLS proxy and app, or auth request | Library inside Caddy, Envoy or HAProxy (experimental) | Cloud proxy (SaaS) |
| **2. License** | MIT | MIT engine; Console with a free plan, paid plans and larger blocklists | AGPL-3.0, paid PRO plugins | GPL-3.0 repository; the console is not open source | MIT, paid BotStopper | Apache-2.0 | Proprietary service |
| **3. Works without an account** | Yes, no telemetry | Yes; shares attack signals unless turned off | Yes; usage statistics and BunkerNet reports unless turned off | Yes; collects install and usage data | Yes, no telemetry documented | Yes, a library | No |
| **4. Fingerprints in rules** | JA4 (QUIC too), HTTP/2, header order | JA3/JA4 not documented; a JA4H helper in the code | Not documented | JA4 | JA4H only | Not documented | JA3 and JA4, Enterprise with Bot Management |
| **5. Behaviour over time** | Decaying reputation per client, network and swarm; the rules for swarms and networks start in shadow | Scenarios over many events | Bans after repeated error codes | Rate limits; the challenge weighs reputation and behaviour | Mostly per request; honeypot hits add weight | Per transaction; Coraza keeps no state between requests yet | Rate limits on all plans; bot score on Enterprise with Bot Management |
| **6. Rules** | CEL and Sigma, signed subscriptions | YAML scenarios and WAF rules, large community Hub; Sigma converter (work in progress) | ModSecurity rules, CRS plugins | Built in the UI | YAML with CEL expressions | ModSecurity rules, CRS plugins | Own rules language |
| **7. Attack strings in bodies** | As a sign, not a filter: libinjection on form, JSON and query values adds points (rules start in shadow); a few known exploits by their markers | Yes: own rules, libinjection, CRS | Yes: CRS 4, on by default | Yes: own semantic engine | Not documented | Yes: CRS | Yes: CRS and managed rules from Pro, a small set on Free |
| **8. Verified bots, AI crawlers** | IP lists, reverse DNS, Web Bot Auth; AI crawlers told apart by purpose and held to robots.txt | IP lists or reverse DNS, AI bots too | Reverse DNS for search engines; robots.txt lists for AI | IP lists of four search engines | IP lists or reverse DNS; blocks AI crawlers by default | CRS plugin for ModSecurity (needs Lua) | IP lists, reverse DNS, Web Bot Auth; AI crawler policies on all plans |
| **9. Challenges** | Proof of work, a wait without JavaScript, Privacy Pass | Proof of work with browser fingerprint; reCAPTCHA, hCaptcha, Turnstile | Cookie, proof of work, own captcha, reCAPTCHA, hCaptcha, Turnstile and more | Browser check with captcha | Proof of work, meta refresh without JavaScript | None built in | Managed and interactive challenges, Turnstile |
| **10. Blocks in the kernel** | nftables, own enforcer (optional) | nftables, iptables, ipset, pf | Through a plugin (needs SysWarden) | Not documented | Not documented | Not documented | At its edge, not on your host |
| **11. Shared threat intelligence** | None of its own; public lists and lookups | **Its core**: a blocklist from its community | BunkerNet; CrowdSec optional | Community IPs and JA4s, more in paid plans | None of its own; DroneBL optional | None of its own; DNS blocklists | From its whole network; managed lists on Enterprise |
| **12. Trying rules safely** | Shadow mode per rule with a verdict, replay of recorded traffic | Simulation per scenario, replay of old logs | Detect mode per service | Audit mode; monitor mode for deny rules | Not documented | Detection-only mode, CRS sampling | Log action on Enterprise; simulator for single requests |
| **13. Logins** | Credential stuffing across accounts, clients and swarms, unusual logins per account; for the endpoints you name, rules start in shadow | Brute-force scenarios for many apps; login rate limits | Bans after repeated 401/403 | Rate limits; optional login gate | Not documented | Not documented | Leaked passwords on all plans; account takeover with Bot Management |
| **14. Waiting room, cache** | Both, for the hosts you choose | Neither documented | Cache | Waiting room | Neither documented | Not documented | Waiting room from Business; cache on all plans |
| **15. Dashboard** | Built in, in five languages; off by default | Cloud Console only; the local one is deprecated | Self-hosted web UI, optional | Built in, self-hosted | None documented; Prometheus metrics | None in the project | Cloud |
| **16. MCP server** | Built in, with OAuth; off by default | Official, writes and tests rules | Official, can change the configuration | Official, read-only, one tool | Not documented | None found | Official, for the whole API |
| **17. HTTP/3** | Yes, off by default | The web server's job | Yes, on by default | No | Not documented | The host proxy's job | Yes |
| **18. Started, GitHub stars** | October 2026, new | 2020, about 16,200 | 2019, about 11,400 | 2023, about 23,700 | 2025, about 25,100 | 2020, about 4,100 (CRS 3,400) | 2010 |
| **19. Commercial support** | None | Yes | Yes, with PRO | Yes, paid plans | BotStopper plans | None found; vendors sell WAFs built on CRS | Yes, paid plans |

*Started* is the year the repository was created, for Cloudflare its launch,
for tempeh its first release. Stars are of 2026-12-22.

## What is free and what is paid

| | Free | Paid only |
| --- | --- | --- |
| **tempeh** | Everything | Nothing |
| **CrowdSec** | Engine, bouncers, WAF, Hub. Console: 500 alerts a month, kept 2 months. Community blocklist: 15,000 addresses if you regularly send signals from unmodified Hub scenarios, otherwise 3,000 | Up to 60,000 addresses without contributing, higher Console quotas and up to a year of alerts, Platinum blocklists (from $1,900 a month), support |
| **BunkerWeb** | Proxy, ModSecurity with CRS, antibot, web UI | OpenID Connect, SAML and LDAP, load balancer, custom pages, Prometheus exporter, reporting, anti-DDoS (PRO, from €49 a month) |
| **SafeLine** | Detection, challenge, rate limits, waiting room, for 10 apps | Geo-blocking, log export, Discord and Telegram messages (Lite); load balancing, own blocking pages, several users, ARM (Pro, $100 a month) |
| **Anubis** | The whole filter | Own branding (BotStopper, from $50 a month) |
| **Coraza + CRS** | Everything | Nothing |
| **Cloudflare** | Proxy, DDoS protection, 5 custom rules, a small managed rule set | CRS and full managed rules (Pro), waiting room (Business), bot score, JA3 and JA4, log action (Enterprise) |

CrowdSec's Console exists only as CrowdSec's cloud service. The dashboard
that ran on your own host is deprecated since version 1.7.0; Prometheus with
Grafana remains. The engine itself works without the Console.

## Where the others are ahead

- **Payload inspection.** The CRS is a mature, publicly tested rule set
  against SQL injection, XSS and the like, and BunkerWeb, CrowdSec and Coraza
  run it. SafeLine has an engine of its own for it. tempeh only asks
  libinjection, one of the CRS's own tools, about SQL and scripts in values,
  and counts the answer as points. It has nothing for command injection, path
  traversal in bodies or the CRS's other classes, and filler in front of an
  attack gets past it.
- **Shared intelligence.** CrowdSec's blocklist comes from its users, and
  Cloudflare learns from its whole network. tempeh knows what it saw itself
  and what public lists say.
- **Beyond the web.** CrowdSec also covers SSH, mail and databases.
- **Volumetric attacks.** Cloudflare absorbs floods on its own network.
  Anything self-hosted is limited by your uplink, tempeh too.
- **Maturity and support.** All of them have been in production for longer,
  with more users, and most sell support. tempeh is a young solo project
  without any.

## Which one for what

| You want | Look at |
| --- | --- |
| Attack strings filtered out of forms and JSON | BunkerWeb, SafeLine, CrowdSec's WAF, or Coraza in the proxy you have |
| A blocklist fed by others, and SSH and mail covered too | CrowdSec |
| Only a barrier against scrapers in front of one app | Anubis |
| Floods absorbed, nothing to run yourself | Cloudflare |
| Clients judged by fingerprint, behaviour and reputation, every decision explained, all on your own host | tempeh |

They also go together. tempeh runs [behind a
CDN](behind-a-cdn.md#behind-a-cdn), takes the blocklists you subscribe to in
CrowdSec's Console as an [address list](sigma-rules.md#address-lists) (the
Community Blocklist comes with CrowdSec's own engine only), and leaves the
bodies to a WAF in the proxy behind it.

## Sources

Read on 2026-12-22.

<details>
<summary><strong>tempeh</strong></summary>

- **Row 1:** [Quick start](quick-start.md#in-front-of-your-reverse-proxy), [Auth requests](auth-requests-nginx-traefik-caddy.md#auth-requests-nginx-traefik-caddy)
- **Row 2:** [`LICENSE`](../LICENSE)
- **Row 3:** [Privacy](privacy.md#privacy)
- **Row 4:** [`internal/fingerprint`](../internal/fingerprint), [Policies](policies-cel.md#policies-cel)
- **Row 5:** [`internal/state`](../internal/state), [`internal/swarm`](../internal/swarm), [Swarms](swarms.md#the-default-swarm-rules)
- **Row 6:** [`internal/policy`](../internal/policy), [`internal/sigma`](../internal/sigma), [`internal/rulesource`](../internal/rulesource)
- **Row 7:** [`internal/body`](../internal/body), [`internal/engine/injection.go`](../internal/engine/injection.go), [`policies/injection.yaml`](../policies/injection.yaml), [`policies/exploits.yaml`](../policies/exploits.yaml), [`policies/agentic-frameworks.yaml`](../policies/agentic-frameworks.yaml), [Request bodies](request-bodies.md#request-bodies)
- **Row 8:** [`internal/verify`](../internal/verify), [`internal/robots`](../internal/robots), [`policies/default.yaml`](../policies/default.yaml)
- **Row 9:** [`internal/edge/challenge.go`](../internal/edge/challenge.go), [`internal/privacypass`](../internal/privacypass)
- **Row 10:** [`internal/kernel`](../internal/kernel)
- **Row 11:** [`internal/feed`](../internal/feed), [`internal/lookup`](../internal/lookup), [`internal/report`](../internal/report)
- **Row 12:** [`internal/rollout`](../internal/rollout), [CLI](cli.md#cli)
- **Row 13:** [`internal/login`](../internal/login), [Logins](logins.md#logins)
- **Row 14:** [`internal/room`](../internal/room), [`internal/cache`](../internal/cache)
- **Row 15:** [`internal/api/dashboard`](../internal/api/dashboard)
- **Row 16:** [`internal/api/mcptools.go`](../internal/api/mcptools.go)
- **Row 17:** [`internal/edge/http3.go`](../internal/edge/http3.go), [HTTP/3](quick-start.md#http3)
- **Row 18:** [`CHANGELOG.md`](../CHANGELOG.md)
- **Row 19:** [Support](support.md#support)

</details>

<details>
<summary><strong>CrowdSec</strong> (1.8.3)</summary>

- **Row 1:** [WAF](https://docs.crowdsec.net/docs/appsec/intro), [bouncers](https://docs.crowdsec.net/u/bouncers/intro)
- **Row 2:** [license](https://github.com/crowdsecurity/crowdsec/blob/master/LICENSE), [pricing](https://www.crowdsec.net/pricing)
- **Row 3:** [Central API](https://docs.crowdsec.net/docs/central_api/intro), [turning sharing off](https://docs.crowdsec.net/u/troubleshooting/configuration), [configuration](https://docs.crowdsec.net/docs/configuration/crowdsec_configuration)
- **Row 4:** [`waf.go`](https://github.com/crowdsecurity/crowdsec/blob/master/pkg/exprhelpers/waf.go) (JA4H)
- **Row 5:** [scenario format](https://docs.crowdsec.net/docs/log_processor/scenarios/format)
- **Row 6:** [Hub](https://github.com/crowdsecurity/hub), [WAF rules](https://docs.crowdsec.net/docs/appsec/rules_syntax), [Sigma converter](https://github.com/crowdsecurity/pySigma-backend-crowdsec)
- **Row 7:** [WAF rules](https://docs.crowdsec.net/docs/appsec/rules_syntax), [CRS](https://docs.crowdsec.net/docs/appsec/crs/intro)
- **Row 8:** [verified bots](https://docs.crowdsec.net/docs/appsec/bot_detection/whats_included)
- **Row 9:** [bot detection](https://docs.crowdsec.net/docs/appsec/bot_detection/intro), [captcha in the nginx bouncer](https://docs.crowdsec.net/u/bouncers/nginx)
- **Row 10:** [firewall bouncer](https://docs.crowdsec.net/u/bouncers/firewall)
- **Row 11:** [community blocklist](https://docs.crowdsec.net/docs/central_api/community_blocklist), [raw IP list](https://docs.crowdsec.net/u/integrations/rawiplist)
- **Row 12:** [simulation](https://docs.crowdsec.net/docs/log_processor/scenarios/simulation), [replay](https://docs.crowdsec.net/u/user_guides/replay_mode)
- **Row 13:** [scenarios in the Hub](https://github.com/crowdsecurity/hub/tree/master/scenarios), [rate limits](https://docs.crowdsec.net/docs/appsec/rate_limiting)
- **Row 15:** [Console quotas](https://docs.crowdsec.net/u/console/alerts/quotas), [the local dashboard's deprecation](https://docs.crowdsec.net/blog/cscli_dashboard_deprecation/)
- **Row 16:** [crowdsec-local-mcp](https://github.com/crowdsecurity/crowdsec-local-mcp)
- **Row 17:** [WAF](https://docs.crowdsec.net/docs/appsec/intro) (the web server takes the requests)
- **Row 18:** [repository](https://github.com/crowdsecurity/crowdsec)
- **Row 19:** [pricing](https://www.crowdsec.net/pricing), [premium support](https://docs.crowdsec.net/u/console/premium_upgrade/premium_support)

</details>

<details>
<summary><strong>BunkerWeb</strong> (1.6.20)</summary>

- **Row 1:** [repository](https://github.com/bunkerity/bunkerweb)
- **Row 2:** [license](https://github.com/bunkerity/bunkerweb/blob/master/LICENSE.md)
- **Row 3:** [usage statistics](https://docs.bunkerweb.io/1.6.20/features/#miscellaneous), [BunkerNet](https://docs.bunkerweb.io/1.6.20/features/#bunkernet)
- **Row 4:** [antibot](https://docs.bunkerweb.io/1.6.20/features/#antibot) (JA3 and JA4 only as values passed to reCAPTCHA Enterprise)
- **Row 5:** [bad behavior](https://docs.bunkerweb.io/1.6.20/features/#bad-behavior)
- **Rows 6 and 7:** [ModSecurity](https://docs.bunkerweb.io/1.6.20/features/#modsecurity)
- **Row 8:** [whitelist](https://docs.bunkerweb.io/1.6.20/features/#whitelist), [robots.txt](https://docs.bunkerweb.io/1.6.20/features/#robotstxt)
- **Row 9:** [antibot](https://docs.bunkerweb.io/1.6.20/features/#antibot)
- **Row 10:** [plugins](https://docs.bunkerweb.io/1.6.20/plugins/)
- **Row 11:** [BunkerNet](https://docs.bunkerweb.io/1.6.20/features/#bunkernet), [CrowdSec](https://docs.bunkerweb.io/1.6.20/features/#crowdsec)
- **Row 12:** [security modes](https://docs.bunkerweb.io/1.6.20/features/#security-modes)
- **Row 13:** [bad behavior](https://docs.bunkerweb.io/1.6.20/features/#bad-behavior)
- **Row 14:** [reverse proxy](https://docs.bunkerweb.io/1.6.20/features/#reverse-proxy) (`USE_PROXY_CACHE`, off by default); a waiting room is not documented
- **Row 15:** [web UI](https://docs.bunkerweb.io/1.6.20/web-ui/)
- **Row 16:** [MCP server](https://docs.bunkerweb.io/1.6.20/advanced/#mcp-server), [bunkerweb-mcp](https://github.com/bunkerity/bunkerweb-mcp)
- **Row 17:** [HTTP/3](https://docs.bunkerweb.io/1.6.20/features/#miscellaneous) (its documentation calls NGINX's support experimental)
- **Row 18:** [repository](https://github.com/bunkerity/bunkerweb)
- **Row 19:** [PRO](https://panel.bunkerweb.io/store/bunkerweb-pro)

</details>

<details>
<summary><strong>SafeLine</strong> (9.4.7)</summary>

- **Row 1:** [architecture](https://docs.waf.chaitin.com/en/reference/articles/SafeLineTechnicalArchitecture)
- **Row 2:** [license](https://github.com/chaitin/SafeLine/blob/main/LICENSE.md), [the maintainers on what is open (2023)](https://github.com/chaitin/SafeLine/issues/532)
- **Row 3:** [deployment](https://docs.waf.chaitin.com/en/GetStarted/Deploy) (asks for no account), [statements](https://docs.waf.chaitin.com/en/reference/statements)
- **Row 4:** [changelog](https://docs.waf.chaitin.com/en/Reference/Changelog) (8.10.0, 9.2.0)
- **Row 5:** [challenge](https://docs.waf.chaitin.com/en/tutorials/advanced/captcha-challenge), [rate limits](https://docs.waf.chaitin.com/en/tutorials/advanced/rate-limiting)
- **Row 6:** [changelog](https://docs.waf.chaitin.com/en/Reference/Changelog) (7.2.0, 9.4.4)
- **Row 7:** [semantic analysis](https://docs.waf.chaitin.com/en/reference/articles/syntax-analysis)
- **Row 8:** [changelog](https://docs.waf.chaitin.com/en/Reference/Changelog)
- **Row 9:** [challenge](https://docs.waf.chaitin.com/en/tutorials/advanced/captcha-challenge), [plans](https://docs.waf.chaitin.com/en/License/Plan) (some modes are Pro)
- **Row 11:** [statements](https://docs.waf.chaitin.com/en/reference/statements), [plans](https://docs.waf.chaitin.com/en/License/Plan)
- **Row 12:** [changelog](https://docs.waf.chaitin.com/en/Reference/Changelog) (9.4.3)
- **Row 13:** [rate limits](https://docs.waf.chaitin.com/en/tutorials/advanced/rate-limiting)
- **Row 14:** [waiting room](https://docs.waf.chaitin.com/en/tutorials/advanced/waiting-room); a response cache is not documented
- **Row 15:** [deployment](https://docs.waf.chaitin.com/en/GetStarted/Deploy)
- **Row 16:** [MCP server](https://github.com/chaitin/SafeLine/blob/main/mcp_server/README.md)
- **Row 17:** [issue 1197](https://github.com/chaitin/SafeLine/issues/1197)
- **Row 18:** [repository](https://github.com/chaitin/SafeLine)
- **Row 19:** [plans](https://cyberserval.tech/landing/safeline)

</details>

<details>
<summary><strong>Anubis</strong> (1.29.1)</summary>

- **Row 1:** [nginx](https://anubis.techaro.lol/docs/admin/environments/nginx), [auth requests](https://anubis.techaro.lol/docs/admin/configuration/subrequest-auth)
- **Row 2:** [license](https://github.com/TecharoHQ/anubis/blob/main/LICENSE), [BotStopper](https://anubis.techaro.lol/docs/admin/botstopper)
- **Row 3:** [default policy](https://github.com/TecharoHQ/anubis/blob/main/data/botPolicies.yaml), [GeoIP](https://anubis.techaro.lol/docs/admin/geoip)
- **Row 4:** [changelog](https://anubis.techaro.lol/docs/CHANGELOG)
- **Row 5:** [thresholds](https://anubis.techaro.lol/docs/admin/configuration/thresholds), [honeypot](https://anubis.techaro.lol/docs/admin/honeypot/overview)
- **Rows 6 and 7:** [expressions](https://anubis.techaro.lol/docs/admin/configuration/expressions) (headers, path and query, no bodies)
- **Row 8:** [default policy](https://github.com/TecharoHQ/anubis/blob/main/data/botPolicies.yaml), [Googlebot](https://github.com/TecharoHQ/anubis/blob/main/data/crawlers/googlebot.yaml)
- **Row 9:** [proof of work](https://anubis.techaro.lol/docs/admin/configuration/challenges/proof-of-work), [meta refresh](https://anubis.techaro.lol/docs/admin/configuration/challenges/metarefresh)
- **Row 11:** [default policy](https://github.com/TecharoHQ/anubis/blob/main/data/botPolicies.yaml) (DroneBL, off by default)
- **Row 15:** [policies and metrics](https://anubis.techaro.lol/docs/admin/policies)
- **Row 17:** [installation](https://anubis.techaro.lol/docs/admin/installation)
- **Row 18:** [repository](https://github.com/TecharoHQ/anubis)
- **Row 19:** [BotStopper](https://anubis.techaro.lol/docs/admin/botstopper)

</details>

<details>
<summary><strong>Coraza and the OWASP CRS</strong> (3.9.0, 4.32.0)</summary>

- **Row 1:** [Coraza](https://github.com/corazawaf/coraza)
- **Row 2:** [Coraza](https://github.com/corazawaf/coraza/blob/main/LICENSE), [CRS](https://github.com/coreruleset/coreruleset)
- **Row 3:** [Coraza](https://github.com/corazawaf/coraza)
- **Row 4:** [variables](https://github.com/corazawaf/coraza.io/blob/main/content/en/docs/seclang/variables.md)
- **Row 5:** [anomaly scoring](https://github.com/coreruleset/documentation/blob/main/content/2-how-crs-works/2-1-anomaly_scoring/index.md), [`initcol.go`](https://github.com/corazawaf/coraza/blob/v3.9.0/internal/actions/initcol.go) (accepted, without effect). ModSecurity keeps counters per address; the [DoS plugin](https://github.com/coreruleset/dos-protection-plugin-modsecurity) uses them
- **Row 6:** [Coraza](https://github.com/corazawaf/coraza), [CRS plugins](https://github.com/coreruleset/plugin-registry)
- **Row 7:** [recommended configuration](https://github.com/corazawaf/coraza/blob/main/coraza.conf-recommended), [CRS and its engines](https://github.com/coreruleset/documentation/blob/main/content/1-getting-started/1-4-engine_integration_options.md)
- **Row 8:** [fake bot plugin](https://github.com/coreruleset/fake-bot-plugin)
- **Row 9:** [extending Coraza](https://github.com/corazawaf/coraza.io/blob/main/content/en/docs/reference/extending.md)
- **Row 10:** [actions](https://github.com/corazawaf/coraza.io/blob/main/content/en/docs/seclang/actions.md)
- **Row 11:** [operators](https://github.com/corazawaf/coraza.io/blob/main/content/en/docs/seclang/operators.md) (`@rbl`)
- **Row 12:** [directives](https://github.com/corazawaf/coraza.io/blob/main/content/en/docs/seclang/directives.md), [sampling](https://github.com/coreruleset/documentation/blob/main/content/2-how-crs-works/2-4-sampling_mode.md)
- **Row 15:** [Coraza](https://github.com/corazawaf/coraza) (its README names a panel by others)
- **Row 16:** [the project's repositories](https://github.com/corazawaf)
- **Row 17:** [Caddy](https://github.com/caddyserver/caddy), [Envoy](https://github.com/envoyproxy/envoy/blob/main/docs/root/intro/arch_overview/http/http3.rst)
- **Row 18:** [Coraza](https://github.com/corazawaf/coraza), [CRS](https://github.com/coreruleset/coreruleset)
- **Row 19:** [CRS and its engines](https://github.com/coreruleset/documentation/blob/main/content/1-getting-started/1-4-engine_integration_options.md)

</details>

<details>
<summary><strong>Cloudflare</strong></summary>

- **Rows 1 and 3:** [how Cloudflare works](https://developers.cloudflare.com/fundamentals/concepts/how-cloudflare-works/)
- **Row 2:** [plans](https://www.cloudflare.com/plans/)
- **Row 4:** [JA3 and JA4](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/)
- **Row 5:** [rate limiting](https://developers.cloudflare.com/waf/rate-limiting-rules/), [bot score](https://developers.cloudflare.com/bots/concepts/bot-score/)
- **Row 6:** [custom rules](https://developers.cloudflare.com/waf/custom-rules/)
- **Row 7:** [managed rules](https://developers.cloudflare.com/waf/managed-rules/), [OWASP CRS](https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/)
- **Row 8:** [bot verification](https://developers.cloudflare.com/bots/reference/bot-verification/), [AI Crawl Control](https://developers.cloudflare.com/ai-crawl-control/)
- **Row 9:** [challenges](https://developers.cloudflare.com/cloudflare-challenges/), [Turnstile](https://developers.cloudflare.com/turnstile/)
- **Row 10:** [DDoS protection](https://developers.cloudflare.com/ddos-protection/)
- **Row 11:** [application services](https://www.cloudflare.com/plans/application-services/), [managed lists](https://developers.cloudflare.com/waf/tools/lists/managed-lists/)
- **Row 12:** [actions](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/), [simulator](https://developers.cloudflare.com/rules/simulator/)
- **Row 13:** [leaked credentials](https://developers.cloudflare.com/waf/detections/leaked-credentials/), [account takeover](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/account-takeover-detections/)
- **Row 14:** [waiting room](https://developers.cloudflare.com/waiting-room/plans/), [cache](https://developers.cloudflare.com/cache/)
- **Row 15:** [security events](https://developers.cloudflare.com/waf/analytics/security-events/)
- **Row 16:** [MCP servers](https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/)
- **Row 17:** [HTTP/3](https://developers.cloudflare.com/speed/optimization/protocol/http3/)
- **Row 18:** [company history](https://www.cloudflare.com/our-story/)
- **Row 19:** [plans](https://www.cloudflare.com/plans/), [support](https://developers.cloudflare.com/support/contacting-cloudflare-support/)

</details>

<details>
<summary><strong>Free and paid</strong></summary>

- **CrowdSec:** [community blocklist](https://docs.crowdsec.net/docs/central_api/community_blocklist), [Console quotas](https://docs.crowdsec.net/u/console/alerts/quotas), [pricing](https://www.crowdsec.net/pricing), [the local dashboard](https://docs.crowdsec.net/blog/cscli_dashboard_deprecation/)
- **BunkerWeb:** [features](https://docs.bunkerweb.io/1.6.20/features/) (PRO ones are marked), [PRO](https://panel.bunkerweb.io/store/bunkerweb-pro)
- **SafeLine:** [plans](https://docs.waf.chaitin.com/en/License/Plan), [prices](https://cyberserval.tech/landing/safeline)
- **Anubis:** [BotStopper](https://anubis.techaro.lol/docs/admin/botstopper)
- **Cloudflare:** [custom rules](https://developers.cloudflare.com/waf/custom-rules/), [managed rules](https://developers.cloudflare.com/waf/managed-rules/), and rows 4, 5, 12 and 14 above

</details>

A row missing under a product has no source to link: its value there is
*not documented* or *none found*.
