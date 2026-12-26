# Project layout

```text
.
├── cmd/tempeh/           CLI: run · ctl · check · simulate · rules · sigma · geoip · enforce · health · version
├── internal/             the packages below (importable only from this module)
├── policies/             default CEL policies
├── rules/release.json    the policies as subscribers get them, signed
├── rules/community/      rules others contributed, a file for each topic; signed in rules/community.json
├── rules/sigma/          local Sigma rules; SigmaHQ rules are synced into sigmahq/
├── deploy/               tempeh.yaml, tempeh.local.yaml (go run), nginx.conf (demo site), docs-nginx.conf, lb/ (HAProxy, nginx, Traefik, Caddy), monitoring
├── docs/                 the documentation, a page per topic, with its logo, screenshots and the site's stylesheet
├── scripts/demo.sh       sends normal and malicious requests
├── scripts/rollout.sh    updates the workers one at a time
├── scripts/docs.sh       makes docs/ into the documentation site (with docs.awk)
├── scripts/sign-rules.sh signs policies/ into rules/release.json, rules/community/ into rules/community.json
├── scripts/release-notes.sh  what the changelog says about a release, for its page on GitHub
├── scripts/fuzz.sh       runs every fuzz target, one after another
├── scripts/landmask.go   the dashboard's world map, countrymask.go its countries, countrycells.go their cells for internal/geo
├── scripts/cdnranges.go  the ranges of the CDNs trusted_proxies knows by name, before a release
├── mkdocs.yml            the documentation site's pages and theme
├── Makefile              build, test, vet, bench, fuzz, sigma-sync, check, docker, demo
├── Dockerfile            build → distroless runtime, plus the enforcer and docs targets
├── .github/workflows     tests and images for each push to main and each release; the check of community rules
├── compose.yml.example   HAProxy + two tempeh workers + nginx; profiles monitoring · kernel · notify · docs
├── CHANGELOG.md, SECURITY.md, CONTRIBUTING.md
└── setup.sh              asks how tempeh should run here and writes compose.yml, config/ (tempeh.yaml in config/tempeh/) and .env
```

<details>
<summary><strong>Packages</strong></summary>

<br/>

| Package | Role |
|---|---|
| `cmd/tempeh` | CLI entry point |
| `internal/edge` | listeners (HTTP/1.1, HTTP/2, HTTP/3), TLS + ClientHello capture, proxying, tarpit, challenges |
| `internal/certs` | certificates by SNI, reloaded when the files change |
| `internal/fingerprint` | ClientHello parser and JA4 (verified against Wireshark, also over QUIC) with its raw form, the names of cipher suites, extensions and signature algorithms, HTTP/2 frames, HTTP/1.1 header order, TCP SYN |
| `internal/classify` | User-Agent categories, UA/TLS consistency, header hash |
| `internal/clientmeta` | OAuth Client ID Metadata Documents for the MCP server: the client_id URL checked, the document fetched from public addresses only, cached and validated |
| `internal/engine` | request model, scoring, decision traces; which values read as SQL or as active HTML |
| `internal/body` | request body inspection while streaming (form, multipart, JSON, XML) |
| `internal/policy` | CEL policies |
| `internal/rulesource` | subscribed rules: the signed release, who may publish what, the plan of what is taken and what waits, the download |
| `internal/sigma` | Sigma compiler (conditions, modifiers, field mapping), the Aho–Corasick prefilter, correlation rules |
| `internal/state` | per-client counters (bounded), bans, hosts, routes, tokens and the other settings made at runtime |
| `internal/events` | ring buffer and JSONL event log; reading the other workers' logs |
| `internal/history` | decisions older than the ring, read back from Graylog, Loki, OpenSearch or Elasticsearch: one pager over their search APIs, a cursor by the time each sorts by, within the time a filter allows |
| `internal/search` | the decisions search: Lucene's query syntax as Graylog reads it, with times (`timestamp:>=now-1h`), matched against decisions and turned into the part Graylog can match itself and the time a log system needs to search |
| `internal/audit` | the audit log: records normalized (who, kind, outcome), written per worker, read back newest first across workers |
| `internal/backup` | snapshots of the setup: tempeh.yaml and the added rules in one archive, a manifest with each file's hash first, read back only whole; kept by kind, the daily one made once; exports and imports, an export's secrets sealed (scrypt, AES-256-GCM) |
| `internal/flock` | file locks between workers that share `/data` |
| `internal/cluster` | state shared with workers on other hosts: counters, sets, secrets, the decision and audit streams |
| `internal/redis` | a small Redis/Valkey client (RESP2, TLS, ACL users, pipelining) |
| `internal/campaign` | what was refused, and what got past, gathered into attacks: one actor, one kind, one host; what got past and what is new first |
| `internal/rollout` | for each rule in shadow, what it would have done enforced, day by day for a week, and whether it is safe to enforce |
| `internal/stats` | per-minute aggregates and top-N tables for reporting |
| `internal/tlslink` | the TLS connections tempeh opens itself (upstream, Redis, OIDC, log system, lookups): each target's latest handshake, post-quantum or classical |
| `internal/verify` | verification of crawler claims: address lists, reverse DNS, Web Bot Auth |
| `internal/edgepush` | bans for a list at the CDN (edge_push): which are handed on and which are held back (`plan.go`), the lists at the CDNs (`cdn.go`, `cloudflare.go`, `fastly.go`, `awswaf.go`), and the one worker that keeps the list (`keeper.go`) |
| `internal/cdnlist` | the address lists of the CDNs trusted_proxies knows by name: where they come from, what is refused, and their refresh while tempeh runs (proxy_lists) |
| `internal/kernel` | nftables enforcer (`tempeh enforce`) |
| `internal/nel` | the network error reports browsers send (Network Error Logging): the policy headers, the checks, the counts |
| `internal/pagescripts` | what the sites' pages load, from browsers' CSP reports: the reporting policy, the checks, the inventory per host, learning and new origins |
| `internal/notify` | alerts through Apprise (batching, attack detection) |
| `internal/api` | admin API, the dashboard, and the MCP server with its OAuth endpoints |
| `internal/config` | tempeh.yaml: defaults, environment, checks |
| `internal/confedit` | changes tempeh.yaml as a person would: the one key or list item rewritten, every comment and blank line around it kept, each edit checked as data, written under a lock with the version before kept |
| `internal/cost` | what a route costs the upstream: fixed and learned |
| `internal/explain` | the decision trace as text (`ctl why`, the dashboard) |
| `internal/feed` | address lists for rules (Spamhaus DROP, Tor exits, ...): lines, CSV and JSON, a service's key in a header or the path, changed in place on reload |
| `internal/intel` | the services tempeh asks about clients, as definition files (built in, and `integrations.dir`): their keys, the hosts those may go to, their lists |
| `internal/lookup` | lookups of suspicious clients at a service (GreyNoise, AbuseIPDB, ...): any service with a lookup in its definition (reading its answer into typed fields), a queue, most suspicious first, a daily limit, the service's allowance spread over its time, and a cache, shared through Redis, never on a request's path |
| `internal/room` | the waiting room: places, tickets and the queue per host, in memory or Redis |
| `internal/report` | reports to AbuseIPDB of enforced blocks for an attack: the categories rules name, a queue, the check before each report, a cooldown per address and a daily limit shared through Redis, a dry run |
| `internal/netguard` | where tempeh does not connect on an admin's say-so: itself, link-local and cloud metadata (routes and lists set on the dashboard) |
| `internal/geo` | countries and networks from MaxMind-format databases, and how far apart countries are at least (cells.go, from the dashboard's map) |
| `internal/labyrinth` | the labyrinth's pages: a word chain from a corpus, pages made from a seed |
| `internal/learn` | what each host's traffic looks like: per-minute counts per host and route, known values and routes learned from good requests, the normal per hour of the day, and the anomalies against it |
| `internal/login` | login endpoints: attempts and failures per client, account and swarm, the sessions good logins start, and each account's usual places (unusual logins) |
| `internal/logship` | log shipping to syslog, GELF, Loki and JSON lines, with a spool |
| `internal/cache` | the cache of upstream answers (RFC 9111, shared): what may be kept and for how long, answers kept in memory by address and variant, one request upstream for many, stale answers while one is asked again or the upstream fails |
| `internal/agentsearch` | search for agents: the crawl of a host as an anonymous visitor (robots.txt, sitemaps, links), its pages in pieces under their headings, a BM25 index per host kept in the data directory, and /.well-known/search |
| `internal/markdown` | a site's HTML pages as Markdown for the agents that ask: which requests want it (Accept), the page read as a browser parses it and written as Markdown (fuzzed), front matter and JSON-LD, the upstream asked for the whole page |
| `internal/mcp` | MCP endpoints: matching, JSON-RPC parsing, their own checks |
| `internal/oidc` | OpenID Connect sign-in for the dashboard (code flow with PKCE, ID token checks) |
| `internal/onion` | the addresses tor gives an onion service's visitors: one client per circuit |
| `internal/openapi` | OpenAPI documents: loading, checking requests, learning endpoints, drafts |
| `internal/page` | the challenge, blocked and error pages, their themes, templates (minimal, split, panel) and languages |
| `internal/sitestyle` | a site's look read off its own start page for `pages.from_site`: HTML, CSS colors and fonts, manifest and icons, checked values only; kept per host and read again in the background |
| `internal/pattern` | rules from an attack: feature combinations its requests share and good requests do not, as suggestions with their CEL |
| `internal/privacy` | pseudonyms of client addresses, with a key that moves on every day |
| `internal/privacypass` | Privacy Pass tokens (RFC 9576 to 9578): challenges, verification, issuer keys |
| `internal/robots` | each host's robots.txt, for the crawlers that claim to honour it |
| `internal/share` | shared links to decisions |
| `internal/swarm` | swarms of clients that look alike, and the networks clients rotate through |
| `internal/bench` | the evaluation benchmark (`make bench`) |

</details>

---

