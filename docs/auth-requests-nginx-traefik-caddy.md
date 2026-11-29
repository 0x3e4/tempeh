# Auth requests (nginx, Traefik, Caddy)

Your reverse proxy can also keep forwarding requests itself and only ask
tempeh about each one: nginx with `auth_request`, Traefik with `forwardAuth`,
Caddy with `forward_auth`. tempeh answers `200` to let the request through,
or `403` with the page to show, the challenge or the blocked page. The path
to your services stays as it is, and removing a few lines takes tempeh out
again.

```mermaid
flowchart LR
    Client([client]) --> Proxy[proxy]
    Proxy -->|200| Service[(your service)]
    Proxy -->|asks| Tempeh["tempeh :8080<br/>/.tempeh/auth"]
    Tempeh -->|200, or 403 with the page| Proxy
```

```yaml
# tempeh.yaml
listen:
  http: ":8080"
  https: ""
trusted_proxies: ["172.30.0.10"]   # the proxy that asks; only it may
auth:
  enabled: true                    # answer at /.tempeh/auth and /.tempeh/page
```

**What the proxy sends.** It names the request it asks about in
`X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host` and
`X-Forwarded-For`; Traefik and Caddy send them on their own. All other
headers are the request's own, so the clearance cookie, the User-Agent and
`Accept-Language` arrive with the question.

A question from a peer not given as an address in `trusted_proxies` gets
`403`; a named range such as `cloudflare` does not count, since anyone can
connect from it. One without `X-Forwarded-Method` and
`X-Forwarded-Uri` gets `400`.

**Paths under `/.tempeh/`** carry the answers to challenges and shared
links, and must reach tempeh directly. A question about a challenge's
answer (a `POST` of the proof of work, or the wait's `GET` with its `wait`
and `to`) gets `200` without a decision; any other spelling is judged.

> [!IMPORTANT]
> `/.tempeh/auth` and `/.tempeh/page` are for the proxy alone. In the
> examples below a visitor never reaches them (nginx: `internal`, Traefik:
> left out of the router, Caddy: `404`). Otherwise a visitor could ask
> tempeh what it thinks of a request of their choosing and read the score.

## nginx

nginx drops the body of an `auth_request` answer. tempeh therefore adds a
ticket (`X-Tempeh-Page`) to every refusal, and nginx fetches the page with
it; a ticket is good for a minute. The headers for both,
`/etc/nginx/snippets/tempeh-ask.conf`:

```nginx
proxy_set_header X-Forwarded-Method $request_method;
proxy_set_header X-Forwarded-Uri    $request_uri;
proxy_set_header X-Forwarded-Host   $host;
proxy_set_header X-Forwarded-Proto  $scheme;
proxy_set_header X-Forwarded-For    $remote_addr;
proxy_pass_request_body off;        # tempeh judges the request, not its body
proxy_set_header Content-Length "";
```

```nginx
server {
    listen 443 ssl;
    server_name site.example.com;
    # ssl_certificate ...;

    location / {
        auth_request /.tempeh/auth;
        auth_request_set $tempeh_page  $upstream_http_x_tempeh_page;
        auth_request_set $tempeh_score $upstream_http_x_tempeh_score;
        error_page 401 403 = @tempeh_page;

        proxy_pass http://app:3000;                    # as before
        proxy_set_header Host $host;
        proxy_set_header X-Tempeh-Score $tempeh_score;  # optional, for the app
    }

    location = /.tempeh/auth {          # the question; internal: not reachable from outside
        internal;
        proxy_pass http://172.30.0.11:8080;
        include /etc/nginx/snippets/tempeh-ask.conf;
    }

    location @tempeh_page {             # the page for a refusal
        rewrite ^ /.tempeh/page break;
        proxy_pass http://172.30.0.11:8080;
        proxy_set_header X-Tempeh-Page $tempeh_page;
        include /etc/nginx/snippets/tempeh-ask.conf;
    }

    location /.tempeh/ {                # the answers to challenges
        proxy_pass http://172.30.0.11:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

`error_page` also catches a `403` from your app if the location sets
`proxy_intercept_errors on`. Such a request has no ticket, and the visitor
gets tempeh's "no valid page ticket". Keep that setting off in locations
with `auth_request`, or give the app's errors their own `error_page` per
status.

## Traefik

A `forwardAuth` middleware on the site's router. A second router, longer and
so preferred, sends `/.tempeh/` to tempeh:

```yaml
# dynamic configuration (file provider)
http:
  middlewares:
    tempeh:
      forwardAuth:
        address: "http://172.30.0.11:8080/.tempeh/auth"
        authResponseHeaders: [X-Tempeh-Score, X-Tempeh-Category, X-Tempeh-Request-Id]
  routers:
    site:
      rule: "Host(`site.example.com`)"
      middlewares: [tempeh]
      service: app
    site-tempeh:
      # Not the proxy's own /.tempeh/auth and /.tempeh/page: asked by a
      # visitor, they are judged on the site's router like any other path.
      rule: "Host(`site.example.com`) && PathPrefix(`/.tempeh/`) && !Path(`/.tempeh/auth`) && !Path(`/.tempeh/page`)"
      service: tempeh
  services:
    app:
      loadBalancer:
        servers: [{url: "http://app:3000"}]
    tempeh:
      loadBalancer:
        servers: [{url: "http://172.30.0.11:8080"}]
```

With Docker labels it is the same: the middleware on the app's router, and
a router for ``PathPrefix(`/.tempeh/`)`` to tempeh.

## Caddy

```
site.example.com {
	handle /.tempeh/* {
		@ask path /.tempeh/auth /.tempeh/page
		respond @ask 404 # the proxy's own questions, not visitors'
		reverse_proxy 172.30.0.11:8080
	}
	handle {
		forward_auth 172.30.0.11:8080 {
			uri /.tempeh/auth
			copy_headers X-Tempeh-Score X-Tempeh-Category X-Tempeh-Request-Id
		}
		reverse_proxy app:3000
	}
}
```

Traefik and Caddy show the visitor tempeh's `403` as it is, page included.

## What differs

- **Like [behind your reverse proxy](behind-your-reverse-proxy.md#behind-your-reverse-proxy):** there
  is no JA4 (unless the proxy sends `ja4_header`) and no kernel blocking.
  `trusted_proxies` has to list the proxy.
- **No bodies.** The proxy sends none, so the
  [body checks](request-bodies.md#request-bodies), form fields in rules and the
  [MCP checks](mcp-servers.md#mcp-servers) don't apply.
- **No responses.** tempeh never sees your app's answer. Rules on the
  status, the error and 404 counters, [learned costs](costs.md#costs) and the
  check of session cookies don't apply. Fixed costs from `costs.routes` do.
- **Every refusal is a `403`**, as a proxy takes nothing but 2xx, 401 and
  403 for an answer. A host not in `hosts` and a client over
  `limits.max_inflight_per_client` get the blocked page, not 421 or 429,
  and the [labyrinth](ai-bots-and-agents.md#labyrinth) becomes a block.
- **No Privacy Pass.** A proxy passes no 401 on, so a
  [Private Access Token](challenges.md#without-the-wait-privacy-pass) can't stand in for
  the challenge; the visitor solves it as everyone else does.
- **The cookie reaches your app.** tempeh can't take the clearance
  (`tempeh_clearance`, or `challenge.cookie`) out of a request it doesn't
  forward. It is signed and bound to the client, so it is no use to the app
  or to anyone who reads it there.
- **Tarpit** holds the answer to the question, so the proxy waits with it.
  With `tarpit.then: forward` the answer is then `200`.
- **What the upstream would have been told** comes with every `200`:
  `X-Tempeh-Request-Id`, `-Score`, `-Category` and, with a JA4, `-JA4`.
  `auth_request_set`, `authResponseHeaders` or `copy_headers` pass them on.
- **Restart, not reload.** `auth.enabled` and `trusted_proxies` take effect
  when tempeh starts.

The examples above were run against nginx 1.27, Traefik 3.1 and Caddy 2.8,
with a browser with and without JavaScript.

---
