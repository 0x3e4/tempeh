# Countries (GeoIP)

tempeh can tag every request with the client's country, as an ISO 3166-1
alpha-2 code in `client.country`. It is used in four places:

- **Policies:** see the examples below.
- **Events:** the `?country=` filter of the events API.
- **Stats:** a `countries` top-N table, also on `/metrics` as
  `tempeh_top_requests{dimension="countries"}`, and every country seen in
  `countries`.
- **[Dashboard](built-in-dashboard.md#built-in-dashboard):** flags, a list of countries you can
  filter by, and the overview's world map.

There are two sources. Set either or both: when a trusted proxy sent the
header, it wins, and the database covers the rest. Both settings are read
at startup.

## Behind Cloudflare or another CDN: the header

```yaml
trusted_proxies: ["172.30.0.10"]   # the proxy that passes the header on
geoip:
  header: CF-IPCountry             # CloudFront: CloudFront-Viewer-Country
```

- **Trusted proxies only.** The header is read only from `trusted_proxies`.
  A client that talks to tempeh directly can't choose its country this way.
- **Special values.** Cloudflare's `XX` (unknown) is ignored. `T1` (Tor) is
  kept.

> [!IMPORTANT]
> Lock the origin to the CDN. The value is only as trustworthy as that: if
> anyone can reach your server directly, past the CDN, they can send the
> header themselves.

## Everyone else: a country database

```yaml
geoip:
  database: /data/dbip-country-lite.mmdb
```

```sh
docker compose exec tempeh-a tempeh geoip sync   # one worker is enough: they share /data
```

`tempeh geoip sync` downloads DB-IP's free *IP to Country Lite* database
for the current month, about 8 MB, IPv4 and IPv6. Early in a month, before
the new file is out, it falls back to the previous month's. It checks that
the download is a valid database, then replaces the file in one step.

Every running worker picks it up within a minute, or at once on
`tempeh ctl reload` or `SIGHUP`, without a restart. A broken file is
rejected and the previous one stays in use. A file that doesn't exist yet
only logs a warning, so you can set the path first and sync afterwards.

DB-IP publishes a new file at the start of each month. A cron job on the
host keeps it current:

```cron
# /etc/cron.d/tempeh-geoip
0 4 3 * * root docker compose -f /opt/tempeh/compose.yml exec -T tempeh-a tempeh geoip sync
```

The same command also fetches DB-IP's network database, to
`/data/dbip-asn-lite.mmdb` (`-asn-dest` for another file; empty for none).
Point `geoip.asn_database` at it for `client.asn`, `client.as_org` and
`client.hosting`; it is picked up the same way:

```yaml
geoip:
  database: /data/dbip-country-lite.mmdb
  asn_database: /data/dbip-asn-lite.mmdb
```

- **Other databases.** `-url` takes any `.mmdb` or `.mmdb.gz` URL, such as
  a mirror. Country and city databases both work. With `-url`, only that
  one file is fetched.
- **MaxMind GeoLite2.** It needs a free account and a license key. Fetch it
  with MaxMind's `geoipupdate` and point `geoip.database` at the file;
  tempeh picks up updates the same way.
- **Without Docker:**
  `tempeh geoip sync -dest /var/lib/tempeh/dbip-country-lite.mmdb`.
- **Attribution.** DB-IP's Lite data is CC BY 4.0. If you show it publicly,
  credit "IP Geolocation by DB-IP".

## When the header and the database disagree

With both sources set, the header still decides `client.country`. tempeh
asks the database anyway, and when it names another country, the event
keeps that one as `country_db`. The dashboard's "why" view shows it next
to the country, e.g. *France FR · the GeoIP database says Montenegro ME*.

This is common with VPNs. Many register an address in one country and
route it from a data centre in another: Cloudflare goes by where the
traffic enters its network, a database often by the registration. Neither
is wrong. `country_db` is for reading only; rules don't see it.

## Using countries in policies

```yaml
rules:
  - id: unexpected-country-on-admin
    title: Admin area from outside the usual countries
    when: req.path_normalized.startsWith("/admin") && client.country != "" && !(client.country in ["DE", "AT", "CH"])
    score: 40
  - id: tor-exit
    when: client.country == "T1" && !client.onion
    score: 20
```

`T1` is Cloudflare's code for Tor. tempeh also gives it to visitors of an
[onion service](onion-services-tor.md#onion-services-tor), with `client.onion`. Hence the
`!client.onion` above: Tor is the only way to reach an onion service, so
it says nothing about the visitor there. The admin rule above also scores
onion visitors, since `T1` is not in its list.

> [!TIP]
> A country is a weak signal. VPNs, mobile carriers and anycast addresses
> land in surprising places: DB-IP puts 1.1.1.1 in Australia. Prefer
> `score` to an outright `block`, and leave `client.country == ""` alone,
> because a missing country is not evidence of anything.

---

