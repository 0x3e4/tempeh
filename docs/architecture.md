# Architecture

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

