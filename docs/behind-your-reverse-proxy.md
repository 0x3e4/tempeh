# Behind your reverse proxy

tempeh doesn't have to be the first hop. Your reverse proxy can stay the
entry point and send selected sites through tempeh and back. That fits when:

- a CDN such as Cloudflare terminates TLS anyway;
- you want to try tempeh on one or two sites before it handles everything;
- you don't want to hand TLS and certificates to tempeh yet.

```mermaid
flowchart LR
    Client([client]) --> Front["nginx :443<br/>TLS · security headers · error pages"]
    Front -->|site.example.com| Tempeh["tempeh :8080<br/>allow · tarpit · block"]
    Tempeh -->|Host is kept| Inner["nginx :8081<br/>internal listener, routes by Host"]
    Inner --> Service[(your service)]
```

Sites without the include keep working exactly as before. To roll a site
back, put its locations back into the public block.

**What you give up.** tempeh never sees the client's connection, so these
stay quiet for requests the proxy forwards:

- JA4, as tempeh never sees the TLS handshake (unless the proxy computes it
  and sends `ja4_header`);
- the checks on the TCP SYN, the HTTP/2 settings and the round trips
  (`ua_tls_mismatch`, `ua_h2_mismatch`, `ua_os_mismatch`, the round-trip
  gap);
- kernel blocking, because every packet comes from the proxy.

Scoring, Sigma, policies, reputation, bans, alerts and stats all work, and
client addresses come from the proxy.

The examples use nginx and tempeh as containers on a shared Docker network
with fixed addresses, because `trusted_proxies` and `set_real_ip_from` take
addresses:

| Container | Address |
| --- | --- |
| nginx | `172.30.0.10` |
| tempeh | `172.30.0.11` |

## 1. tempeh

```yaml
# tempeh.yaml (start from the one in the image: docker cp <container>:/etc/tempeh/tempeh.yaml .)
listen:
  http: ":8080"
  https: ""                           # the proxy terminates TLS
upstream: "http://172.30.0.10:8081"   # nginx's internal listener
trusted_proxies: ["172.30.0.10"]      # nginx may set X-Forwarded-For
hosts: [example.com, "*.example.com"] # other names get 421
admin:
  listen: ":9000"                     # not published: tempeh ctl inside, health checks from the network
```

Keep `admin.listen` on all interfaces and leave the port unpublished. A
load balancer in front checks `/healthz` there (see [Several
workers](several-workers-updates-without-downtime.md#several-workers-updates-without-downtime)), and with
`127.0.0.1:9000` it would find every worker down. Everything but `/healthz`
needs the admin token; `admin.metrics_auth` closes `/metrics` too when other
containers share the network.

```yaml
# compose.yml next to it
services:
  tempeh:
    image: tempeh:dev
    restart: unless-stopped
    volumes:
      - ./tempeh.yaml:/etc/tempeh/tempeh.yaml:ro
      - tempeh-data:/data
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    networks:
      proxy:
        ipv4_address: 172.30.0.11   # no ports: only nginx talks to tempeh

networks:
  proxy:
    name: proxy
    external: true   # the network nginx is already on

volumes:
  tempeh-data:
```

Start tempeh before you reload nginx. Otherwise the switched sites answer
with 502 until it's up.

### Which names tempeh serves

`hosts` lists the names tempeh serves; `*.example.com` stands for the
subdomains, so the example lists `example.com` too. Empty, every name is
served. A request naming another one gets 421 and never reaches nginx, whose
default `server` would otherwise answer it. So does a request whose `Host`
is no usable name at all, even with `hosts` empty.

A browser sees the *page not found* page, in its language; a script a line
of text. The request costs the client nothing: a name missing from `hosts`
is as likely as a scanner's guess.

**Proxy requests.** A request that asks tempeh to pass it on to another
site, as one asks a proxy, is another matter: in absolute form
(`GET http://bank.example/ HTTP/1.1`) for a name tempeh does not serve, or
a `CONNECT`. Attack frameworks try it on every server they find, to go out
through it, often to banks and payment services. It gets 403 and counts
against the client as a block does, so a client that keeps trying is
banned, and the attacks page shows it as *proxy attempts*. The sites it
wanted to reach stay out of the list of names refused, where they would
look like names missing from `hosts`. An HTTP/1.1 `CONNECT` is one with
`hosts` empty too, since a site has no use for it (a WebSocket upgrades);
the absolute form needs `hosts` to tell your names from others.

So is a request line whose target is neither a path nor an absolute URI
with a host, `hosts` set or not: `GET x:http://shop.example.com/.env`
parses as a URI with no path at all. The rules would judge an empty path
while the upstream, sent the line as it came, reads it as an absolute URI
and serves `/.env`, or a page of another site it hosts. Only `OPTIONS *`
keeps its `*`. The event keeps the target as it was sent.


This matters for MCP and login endpoints. They are set up for a host, and
the same path under a name tempeh doesn't know would reach the app without
their checks. Endpoint paths are compared the way lenient routers compare
them: `/MCP`, `/mcp/` and `/mcp;x=1` are all `/mcp`.

**Hosts not served.** The dashboard's *configure* → *hosts* lists the names
refused in the last 24 hours, busiest first, with a `hosts:` line to copy
that adds them to what is served now. Add yours. The rest are guesses,
which *hide* takes off the list in this browser (*show hidden* brings them
back). A name served since leaves the list at once.

**Changing the list without a restart.** A reload (`tempeh ctl reload`, the
dashboard's *reload rules*, SIGHUP or `watch_rules`) takes up a changed
`hosts` in tempeh.yaml.

With `dashboard.actions` on, the dashboard's *Hosts* section adds and
removes names too, as does `POST /v1/hosts`, and every refused name in
*Hosts not served* has a *serve* button. Where tempeh may write its config
file, the names go [into `hosts` there](changing-things-from-the-dashboard.md#written-into-tempehyaml), those
already in it included. Otherwise they are kept in `hosts.json` next to
`state.bans_file`, shared by all workers (through Redis with
`cluster.redis`), and served next to the ones in tempeh.yaml, which stay
fixed there.

Adding the first name to an empty list asks first: from then on only the
listed names are served, so it takes along the names served in the window
shown.

The field over the list finds names as you type: any part of one, or a full
name such as `a.apps.example.com`, which also finds the `*.apps.example.com`
that serves it. For admins, *serve* adds what is typed. Viewers get the
search alone.

## 2. nginx

Once, at `http` level in `nginx.conf` (WebSocket upgrades):

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

A shared snippet for every site that goes through tempeh,
`/etc/nginx/snippets/tempeh.conf`:

```nginx
proxy_pass http://172.30.0.11:8080;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $remote_addr;   # the client, as nginx resolved it
proxy_set_header X-Request-ID $request_id;       # one id from the access log to the backend
proxy_set_header X-Forwarded-Proto $scheme;      # https: tempeh holds browsers to what they send over it
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
```

Each site gets two `server` blocks with the same `server_name`:

```nginx
# public: TLS, headers and error pages stay here
server {
    listen 443 ssl;
    server_name site.example.com;
    ssl_certificate     /etc/letsencrypt/live/site.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/site.example.com/privkey.pem;

    # add_header ...;                          # security headers: here, not on 8081
    # error_page 502 504 /tempeh-down.html;   # tempeh itself down; tempeh has pages for the rest

    location / {
        include /etc/nginx/snippets/tempeh.conf;
    }

    # server-sent events: no buffering, long timeout
    # location /api/events {
    #     include /etc/nginx/snippets/tempeh.conf;
    #     proxy_buffering off;
    #     proxy_read_timeout 1d;
    # }
}

# internal: tempeh comes back here; your previous locations, almost unchanged
server {
    listen 8081;
    server_name site.example.com;
    access_log off;                   # already logged on 443

    set_real_ip_from 172.30.0.11;     # trust tempeh only
    real_ip_header   X-Real-IP;       # set by tempeh to the resolved client

    location / {
        proxy_pass http://app:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;               # not $scheme
        proxy_set_header X-Request-ID      $http_x_request_id;  # not $request_id
    }
}
```

> [!WARNING]
> Don't add `listen 8081` to the public block. That sends requests in a
> loop between nginx and tempeh.

Port 8081 isn't published, so only containers on the network can reach it.
Then:

```sh
nginx -t && nginx -s reload
docker compose exec tempeh tempeh ctl events -n 20   # your real address should show up here
```

## Things that differ from a direct setup

**`X-Forwarded-Proto`.** nginx talks plain HTTP to tempeh. With
`X-Forwarded-Proto $scheme` in the snippet, tempeh knows the client came
over HTTPS and passes `https` on. On 8081, though, `$scheme` is `http`. Set
`https` explicitly in the internal block, or apps and SSO proxies (OAuth
redirects, `X-Original-URL`) build `http://` links.

**Client address.** In the public block, nginx sends `$remote_addr`: the
address it resolved itself, from the TCP peer or a CDN header. tempeh reads
`X-Forwarded-For` from the right and only trusts `trusted_proxies`. In the
internal block, `X-Real-IP` gives your services the resolved client.

`set_real_ip_from` sits in the server block because there it replaces any
list inherited from `http` level, for example Cloudflare's ranges with
`real_ip_header CF-Connecting-IP`. nginx allows only one `real_ip_header`
per level, so the internal block gets its own.

**Request ids.** Pass the public block's `$request_id` along and read it
back as `$http_x_request_id`. Your backend then logs the same id as the
access log. tempeh's own id is in `X-Tempeh-Request-Id`, for
`tempeh ctl why`.

**Streaming.** WebSockets and server-sent events pass through tempeh.
Disable buffering for SSE in the public block, as before.

**Timeouts.** tempeh expects each request, including its body, within
`limits.read_timeout` (60 s). Raise it if you accept large uploads, or give
the upload paths a route with `timeout.read`.

tempeh waits up to 60 s for the response headers from the upstream.
Endpoints that take longer get a 504, whatever `proxy_read_timeout` says:
raise `upstream_timeout.response`, or give them a route with
`timeout.response` (see [Timeouts](routes-and-backends.md#timeouts)).

**Error pages.** tempeh shows its own pages for its 403 and for an upstream
that doesn't answer, and with `pages.errors` for your services' errors too
(see [Pages](pages.md#pages)). `proxy_intercept_errors` on the public block would
replace them with nginx's. To keep tempeh's, give the public block an
`error_page` only for 502 and 504, for when tempeh itself is down. The
internal block passes status codes through unchanged.

**Logs.** The public block logs every request. Use `tempeh ctl events`, or
[log shipping](log-shipping-syslog-gelf-loki.md#log-shipping-syslog-gelf-loki), for tempeh's view (score,
rules, category).

To run two workers in this layout, so updates don't interrupt the sites, see
[Behind your reverse proxy, with two workers](several-workers-updates-without-downtime.md#behind-your-reverse-proxy-with-two-workers).

**Moving to tempeh as the entry point later:**

1. Publish tempeh's ports (`"80:8080"`, `"443:8443"`) and give it the
   certificates (see [Running it for real](running-it-for-real.md#running-it-for-real)).
2. Remove `ports:` from nginx.
3. Set `trusted_proxies` back to `[]`.

The internal `8081` blocks can stay as they are. Sites behind a CDN keep the
layout above.

---

