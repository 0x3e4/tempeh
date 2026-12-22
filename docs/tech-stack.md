# Tech stack

| Component | Technology |
| --- | --- |
| Language | Go 1.27, standard library HTTP server and `httputil.ReverseProxy`; HTTP/3 and QUIC from [quic-go](https://github.com/quic-go/quic-go) |
| Policies | [cel-go](https://github.com/google/cel-go) with the strings, network, sets and lists extensions |
| Injection signs | [libinjection-go](https://github.com/corazawaf/libinjection-go) on form, JSON and query values |
| Detections | [Sigma](https://sigmahq.io) compiled by tempeh's own engine, with an Aho–Corasick prefilter and correlation rules; [SigmaHQ](https://github.com/SigmaHQ/sigma) web rules |
| Search | Lucene's query syntax as Graylog and Kibana read it (the classic query parser's rules), parsed and matched by tempeh's own fuzzed parser; for older decisions rendered as a Graylog query, a LogQL selector with label filters, or an OpenSearch/Elasticsearch bool filter |
| Fingerprinting | [JA4](https://github.com/FoxIO-LLC/ja4) from the raw ClientHello (and for QUIC from crypto/tls's ClientHelloInfo); the HTTP/1.1 header order; HTTP/2 frames in Akamai's fingerprint format, header blocks read with [x/net/http2/hpack](https://pkg.go.dev/golang.org/x/net/http2/hpack); forward-confirmed reverse DNS |
| Sign-in and tokens | OpenID Connect (code flow with PKCE) and Privacy Pass (RFC 9576 to 9578), both verified with the standard library only |
| APIs | OpenAPI 3.0 and 3.1 documents, checked with tempeh's own JSON Schema validator (standard library only) |
| Pages | `html/template` with a nonce CSP; a site's own look read with [x/net/html](https://pkg.go.dev/golang.org/x/net/html)'s tokenizer and tempeh's own fuzzed reader of CSS colors (hex, rgb, hsl, oklch, `light-dark()`, `var()`) |
| Search for agents | tempeh's own crawler (robots.txt, sitemaps with encoding/xml) and a BM25 index of its own, standard library only |
| Markdown for agents | pages parsed with [x/net/html](https://pkg.go.dev/golang.org/x/net/html) as a browser does, their charset read with x/net/html/charset, written as Markdown (GitHub's tables) by tempeh's own fuzzed converter |
| Backups | snapshots as gzipped tar archives with a SHA-256 manifest (standard library); an export's secrets sealed with AES-256-GCM under a key from [x/crypto/scrypt](https://pkg.go.dev/golang.org/x/crypto/scrypt) |
| Kernel | nftables (`nft -f`, interval sets with timeouts, prerouting at priority raw) |
| Alerts | [apprise-api](https://github.com/caronc/apprise-api) |
| Log shipping | syslog (RFC 5424, RFC 3164, RFC 5425 TLS, RFC 6587 framing), GELF 1.1, Loki push API, JSON lines; read back through Graylog's search API, Loki's query_range and the _search API of OpenSearch 2 and 3 and Elasticsearch 8 and 9 |
| Reporting | Prometheus text exposition, Space-Saving top-N, Grafana 12 dashboard |
| Container | distroless static (non-root, read-only); Alpine with nftables for the enforcer |
| Deployment | Docker Compose |

---

