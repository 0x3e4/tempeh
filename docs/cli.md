# CLI

```
tempeh run       -config tempeh.yaml          start proxy + admin API
tempeh check     -config tempeh.yaml          validate config, policies, Sigma
tempeh simulate  -events data/events.jsonl [-policies new.yaml] [-sigma dir]
tempeh sigma     sync | lint <paths>
tempeh rules     keygen -o KEYFILE | sign -key KEYFILE -name NAME -o release.json <files> | verify -key KEY FILE   publish rules others can subscribe to
                 check [-own policies] <files>   check packs before a pull request for the community
tempeh geoip     sync [-dest /data/dbip-country-lite.mmdb] [-url URL]   country database for client.country
tempeh enforce   -ports 80,443 [-url url,...] [-token-file] [-never cidr,...] [-dry-run]   kernel blocking (CAP_NET_ADMIN)
tempeh health                                  exit 0 if the admin API answers (for HEALTHCHECK)
tempeh version
tempeh ctl       status | stats [-window 1h] | rules [-hits] | rule <id> -mode enforce|shadow|off|default | except <id> -when CEL [-note] [-test|-rm]
                 reload (also the GeoIP database) | logs test | sigma ls|test [-since 24h]|add|rm|sync | events [-action block|tarpit|challenge|shadow] [-ip IP|CIDR] [-api NAME [-op OP|unknown]] [-backend NAME|-] [-rule] [-category] [-status 4xx] [-mcp] [-bot -verified yes|no|unverifiable] [-q text] [-older]
                 rule-sources [add tempeh|community | add <name> -url URL -key KEY [-packs a,b] [-trust full] | add <name> -join CODE | rejoin <name> CODE | rm|sync <name> | diff|take|keep <rule-id> | send <name> <rule-id> [-note] [-yes]]
                 contribute <rule-id>   a rule of yours as a file for the community; sends nothing
                 rule-hub [on -host HOST [-packs a,b] [-inbox] | off | add|rm <node> | show|take|reject <id> [-mode] [-yes] [-note]]
                 edge-push [sync]
                 why <request-id> | client <ip> | forgive <ip> | allow <ip> | swarms [-host] | attacks [-host] [-kind] [-all] [<id>] | openapi [<api> [-draft]] | bans | ban <ip|cidr|ja4|swarm[@host]> [-ttl 1h] [-reason] | unban <id>
                 audit [-since 24h] [-kind change|sign-in|refused|automatic|view] [-actor] [-action] [-q text]
                 backup ls | create [name] | show <id> | restore <id> [-at A] [-passphrase-file F] <section>...|all | export <id> [-o file] [-secrets] | import <file> | rm <id>
                 share <request-id> | -ip|-asn|-country|-host|-path|-rule|-q|-mcp|-bot|-api|-backend … [-limit 10000] [-ttl 24h] [-views 1] [-detail summary|technical] [-note text] | shares [rm <id>]
                 blocklist | unblock <ip|prefix> | hosts [add <name...> | rm <name>]
                 routes [add <host> <upstream> [-host upstream] [-tls-verify full|ignore_expiry|off] | rm <host> | show|versions <host> | plan|set <host> <file> | restore <host> <version>]
                 backends show|versions <name> | plan|set <name> <file> | restore <name> <version> | rm <name>
                 servers [drain|maintenance <address> [-reason text] [-for 2h] [-force] | ready <address>]
                 cache [purge <host>|all [<path prefix>]]
                 tokens [add <name> -role viewer|operator|admin [-ttl 90d] | rm <id>]
                 bots [<category> allow|verified|challenge|block|rules | known]
                 bypass|attack|wait all|<host> -for 1h [-active 300] [-per-minute 60] [-queue fifo|random|reject] [-json-wait on|off] | bypass|attack|wait off all|<host>
```

The `ctl` commands talk to the admin API. They use `TEMPEH_ADMIN_URL`
(default `http://127.0.0.1:9000`, or `-url`) and `TEMPEH_ADMIN_TOKEN` (or
`-token`); inside the container the token file `/data/admin.token` is used
automatically (`TEMPEH_ADMIN_TOKEN_FILE` names another). Add `-json` to get
raw output, and `tempeh ctl help` lists every command with its options.

Example `simulate` output after making a rule stricter:

```
ACTION  RECORDED  SIMULATED
allow   5         4
tarpit  3         2
block   4         6

2 decisions would change
  allow → block      1
  tarpit → block     1
```

---

