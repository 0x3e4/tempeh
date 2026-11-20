#!/bin/sh
# setup.sh: asks how tempeh should run on this host and writes the files for
# it: compose.yml, config/tempeh/tempeh.yaml (or config/tempeh.yaml), the load
# balancer's configuration in
# config/ and secrets in .env.
#
#   ./setup.sh             ask; Enter takes the answer in [brackets]
#   ./setup.sh --defaults  take every default: two workers behind HAProxy,
#                          a self-signed certificate and the demo site
#
# Run it again to change your answers. Files it replaces are kept as
# <file>.bak-<time>.
set -eu
cd "$(dirname "$0")"

defaults=
case ${1:-} in
  --defaults) defaults=yes ;;
  -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  '') ;;
  *) echo "setup: unknown option $1 (try --help)" >&2; exit 2 ;;
esac

# ---- asking ------------------------------------------------------------------

say() { printf '%s\n' "$*"; }
section() { say ""; say "== $* =="; }

# ask VAR PROMPT DEFAULT: an empty answer takes the default.
ask() {
  _var=$1 _prompt=$2 _def=$3
  if [ -n "$defaults" ]; then
    eval "$_var=\$_def"
    return
  fi
  if [ -n "$_def" ]; then printf '%s [%s]: ' "$_prompt" "$_def"; else printf '%s: ' "$_prompt"; fi
  IFS= read -r _reply || _reply=
  [ -n "$_reply" ] || _reply=$_def
  eval "$_var=\$_reply"
}

# choose VAR PROMPT DEFAULT OPTION...: a number from the list.
choose() {
  _cvar=$1 _cprompt=$2 _cdef=$3
  shift 3
  say ""
  say "$_cprompt"
  _i=1
  for _o in "$@"; do
    say "  $_i) $_o"
    _i=$((_i + 1))
  done
  while :; do
    ask _pick "Choose" "$_cdef"
    case $_pick in
      ''|*[!0-9]*) ;;
      *) if [ "$_pick" -ge 1 ] && [ "$_pick" -le $# ]; then break; fi ;;
    esac
    say "Answer with a number from 1 to $#."
    [ -z "$defaults" ] || exit 2
  done
  eval "$_cvar=\$_pick"
}

# yesno VAR PROMPT DEFAULT(y|n): VAR becomes y or n.
yesno() {
  while :; do
    ask _yn "$2 (y/n)" "$3"
    case $_yn in
      y|Y|yes) eval "$1=y"; return ;;
      n|N|no) eval "$1=n"; return ;;
    esac
    say "Answer y or n."
  done
}

# number VAR PROMPT DEFAULT MIN MAX
number() {
  while :; do
    ask "$1" "$2" "$3"
    eval "_n=\$$1"
    case $_n in
      ''|*[!0-9]*) ;;
      *) if [ "$_n" -ge "$4" ] && [ "$_n" -le "$5" ]; then return; fi ;;
    esac
    say "Answer with a number from $4 to $5."
    [ -z "$defaults" ] || exit 2
  done
}

# A comma-separated answer as a YAML list: "a.example.com, *.example.org"
# becomes [a.example.com, "*.example.org"].
yaml_list() {
  printf '%s' "$1" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -v '^$' |
    awk 'BEGIN { printf "[" } { if (NR > 1) printf ", "; if ($0 ~ /^[A-Za-z0-9.:\/-]+$/) printf "%s", $0; else printf "\"%s\"", $0 } END { printf "]" }'
}

have_docker() { command -v docker >/dev/null 2>&1; }

say "tempeh setup"
say ""
say "This asks how tempeh should run here and writes compose.yml, config/ and"
say ".env for it. Press Enter to take the answer in [brackets]."

# ---- 1. how many workers -----------------------------------------------------

section "Workers"
choose mode "How should tempeh run?" 2 \
  "Single instance: one container. Simplest; an update means a few seconds without service." \
  "Cluster on this host: several workers behind a load balancer. Updates without downtime." \
  "Cluster across hosts: workers here and on other hosts share their state through Redis (Valkey)."
workers=1
prefix=
if [ "$mode" != 1 ]; then
  number workers "How many workers on this host?" 2 2 9
fi
if [ "$mode" = 3 ]; then
  host=$(hostname 2>/dev/null | cut -d. -f1 | tr 'A-Z' 'a-z')
  ask prefix "A name for this host's workers (unique in the cluster)" "${host:-host1}"
  prefix=$(printf '%s' "$prefix" | tr -cd 'a-z0-9-')
fi

# ---- 2. TLS ------------------------------------------------------------------

section "TLS"
choose tlsmode "Where should TLS (HTTPS) end?" 1 \
  "At tempeh. It holds the certificates and sees each client's TLS handshake (JA4, the HTTP/2 and TCP fingerprints): the best detection." \
  "At Caddy in front. Caddy gets certificates from Let's Encrypt by itself; tempeh loses the TLS, HTTP/2 and TCP signals." \
  "Somewhere else already (Cloudflare, your own reverse proxy). tempeh speaks plain HTTP behind it."
certs=
caddytls=1
acme_email=
trusted_ext=
cloudflare=n
case $tlsmode in
  1)
    say ""
    say "tempeh reads certificates from a folder with one subfolder per site, each with"
    say "fullchain.pem and privkey.pem, as certbot writes them (/etc/letsencrypt)."
    ask certs "Folder with your certificates (empty: a self-signed one, for testing)" ""
    if [ -n "$certs" ] && [ ! -d "$certs" ]; then
      say "Note: $certs does not exist here (yet). Create it before you start tempeh."
    fi
    ;;
  2)
    choose caddytls "Where should Caddy get its certificates?" 1 \
      "Let's Encrypt. The site names must point to this host, ports 80 and 443 open." \
      "Caddy's own CA, for testing (browsers warn)."
    if [ "$caddytls" = 1 ]; then
      ask acme_email "Email for Let's Encrypt notices (optional)" ""
    fi
    ;;
  3)
    yesno cloudflare "Is it Cloudflare?" n
    if [ "$cloudflare" = y ]; then
      say "tempeh will trust X-Forwarded-For from Cloudflare's addresses and read the"
      say "country from CF-IPCountry. Cloudflare's ranges: https://www.cloudflare.com/ips/"
      def="173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22"
    else
      def=
    fi
    while :; do
      ask trusted_ext "Addresses of that proxy, comma-separated IPs or CIDRs (tempeh trusts X-Forwarded-For only from them)" "$def"
      [ -n "$trusted_ext" ] && break
      say "tempeh needs them: without, it would see the proxy as the client."
      [ -z "$defaults" ] || exit 2
    done
    ;;
esac

# ---- 3. load balancer --------------------------------------------------------

lb=none
if [ "$tlsmode" = 2 ]; then
  lb=caddy
elif [ "$workers" -gt 1 ]; then
  if [ "$tlsmode" = 1 ]; then
    choose lbpick "Which load balancer in front of the workers?" 1 \
      "HAProxy: checks every worker each second and moves clients before one stops. Recommended." \
      "nginx: the same without health checks; notices a worker is gone when it refuses a connection." \
      "Traefik: no per-client hashing for TCP, so the workers then share their state through Redis."
  else
    choose lbpick "Which load balancer in front of the workers?" 1 \
      "HAProxy: checks every worker each second and moves clients before one stops. Recommended." \
      "nginx: the same without health checks."
  fi
  case $lbpick in 1) lb=haproxy ;; 2) lb=nginx ;; 3) lb=traefik ;; esac
fi

# ---- 4. upstream and networks -----------------------------------------------

section "Behind tempeh"
say "Where does tempeh send the requests it lets through? Your app, or the"
say "reverse proxy in front of your services (Traefik, nginx, ...). A service on"
say "this host itself: http://host.docker.internal:PORT."
ask upstream "Upstream URL (empty: a demo site, to try tempeh)" ""
verify=full
sni=n
if [ -n "$upstream" ]; then
  case $upstream in
    http://*|https://*) ;;
    *) upstream="http://$upstream"; say "Taken as $upstream." ;;
  esac
  case $upstream in
    https://*)
      choose vpick "How much of the upstream's certificate should tempeh check?" 1 \
        "All of it (it must be valid for the name)." \
        "All but the expiry date." \
        "Nothing (self-signed, any name)."
      case $vpick in 1) verify=full ;; 2) verify=ignore_expiry ;; 3) verify=off ;; esac
      yesno sni "Does the upstream keep a certificate per site (it answers several sites over https)?" n
      ;;
  esac
fi
say ""
say "If the upstream (or the proxy in front of tempeh) is a container, tempeh"
say "has to join its Docker network."
ask extnet "Existing Docker network to join (empty: none)" ""
if [ -n "$extnet" ] && have_docker && ! docker network inspect "$extnet" >/dev/null 2>&1; then
  say "Note: there is no network $extnet here (yet). Create it before you start tempeh."
fi
while :; do
  ask subnet "Address range for tempeh's own network (a /24 that no other network uses)" "192.168.231.0/24"
  case $subnet in
    *.*.*.0/24) break ;;
  esac
  say "Give a /24 that ends in .0/24, such as 192.168.231.0/24."
  [ -z "$defaults" ] || exit 2
done
net3=${subnet%.0/24}
lbip="$net3.10"

# ---- 5. ports and names ------------------------------------------------------

section "Ports and names"
publish=y
if [ "$tlsmode" = 3 ] && [ -n "$extnet" ]; then
  yesno publish "Publish tempeh's port on this host too? (n: your proxy reaches it over $extnet)" n
fi
http_port=80
https_port=443
bind=0.0.0.0
if [ "$publish" = y ]; then
  number http_port "Public HTTP port" 80 1 65535
  if [ "$tlsmode" != 3 ]; then
    number https_port "Public HTTPS port" 443 1 65535
  fi
  ask bind "Address to listen on (0.0.0.0: all)" "0.0.0.0"
fi
while :; do
  ask hosts "Site names tempeh serves, comma-separated (empty: any name)" ""
  [ "$tlsmode" != 2 ] || [ -n "$hosts" ] && break
  say "Caddy needs the names to get certificates for them."
  [ -z "$defaults" ] || { hosts="shop.example.com"; caddytls=2; break; }
done

# ---- 6. Redis ----------------------------------------------------------------

redis=none
redis_url=
redis_bind=
if [ "$mode" = 3 ] || [ "$lb" = traefik ]; then
  section "Shared state (Redis)"
  if [ "$mode" = 3 ]; then
    choose rpick "Where is the Redis (or Valkey) the workers share?" 1 \
      "Run Valkey on this host; the other hosts connect to it." \
      "It runs already; I have its URL."
  else
    say "Traefik spreads connections round robin, so the workers share each client's"
    say "numbers through Valkey, which runs next to them."
    rpick=3
  fi
  case $rpick in
    1)
      redis=here
      while :; do
        ask redis_bind "This host's address the other hosts reach it on (private network)" ""
        [ -n "$redis_bind" ] && break
        say "The other hosts need it to connect."
        [ -z "$defaults" ] || exit 2
      done
      ;;
    2)
      redis=external
      while :; do
        ask redis_url "Redis URL (redis://user:password@host:6379/0, rediss:// for TLS)" ""
        case $redis_url in redis://*|rediss://*) break ;; esac
        say "It starts with redis:// or rediss://."
        [ -z "$defaults" ] || exit 2
      done
      ;;
    3) redis=local ;;
  esac
fi

# ---- 7. dashboard and extras -------------------------------------------------

section "Dashboard and extras"
yesno dashboard "Turn on the web dashboard? It has no login of its own: put your login proxy (Authentik, oauth2-proxy) in front" n
dash_actions=n
dash_user=
dash_host=
if [ "$dashboard" = y ]; then
  ask dash_host "The name you open it under (only that Host is answered)" "tempeh.example.com"
  yesno dash_actions "May the dashboard change things (bans, rules, bypass)?" n
  if [ "$dash_actions" = y ]; then
    ask dash_user "Header your login proxy names the user in: X-authentik-username, X-Forwarded-User, ... (empty: none, changes are by \"dashboard\")" ""
  fi
fi
# What the dashboard and tempeh ctl change of what tempeh.yaml holds (hosts,
# routes, bot rules, rule modes, the pages) goes into tempeh.yaml itself
# when tempeh may write it: config/tempeh/ is then mounted writable for
# tempeh alone, the rest of config/ stays read-only.
yesno writecfg "Let tempeh write the changes made on the dashboard or with tempeh ctl into config/tempeh/tempeh.yaml?" y
yesno geoip "Look up each client's country and network (free DB-IP databases)?" y
enforcer=n
if [ "$tlsmode" = 1 ] && [ "$(uname -s 2>/dev/null)" = Linux ]; then
  yesno enforcer "Drop escalated clients in the kernel too (nftables on this host)?" n
fi
yesno monitoring "Run Prometheus and Grafana with tempeh's dashboard (on this host only)?" n
# The dashboard serves the documentation under docs/ itself (the image
# brings it). A site of its own needs the docs service, served by tempeh.
yesno docs "Also publish tempeh's documentation as a site of its own (the dashboard has it under docs/ anyway)?" n
docs_host=
if [ "$docs" = y ]; then
  ask docs_host "The site name tempeh serves it under (empty: none)" ""
  if [ -z "$docs_host" ]; then
    docs=n
  elif [ -n "$hosts" ]; then
    hosts="$hosts, $docs_host"
  fi
fi
yesno notify "Send alerts (Discord, Slack, Telegram, ntfy, email, ...) through Apprise?" n
apprise_urls=
if [ "$notify" = y ]; then
  ask apprise_urls "Apprise URLs, space-separated (e.g. ntfy://ntfy.sh/my-topic)" ""
fi
ask image "Image: build it from this folder, or the name of a published image" "build"

# ---- summary -----------------------------------------------------------------

letters="a b c d e f g h i"
names=
i=0
for l in $letters; do
  [ "$i" -lt "$workers" ] || break
  if [ "$workers" = 1 ] && [ "$mode" = 1 ]; then
    names=tempeh
  else
    names="$names tempeh-$l"
  fi
  i=$((i + 1))
done
names=$(echo $names)
first=${names%% *}

section "Summary"
case $mode in
  1) say "Mode:          single instance ($first)" ;;
  2) say "Mode:          cluster on this host: $names" ;;
  3) say "Mode:          cluster across hosts; here: $names (nodes $prefix-a ...)" ;;
esac
case $tlsmode in
  1) say "TLS:           at tempeh, ${certs:-self-signed certificate}" ;;
  2) say "TLS:           at Caddy ($( [ "$caddytls" = 1 ] && echo "Let's Encrypt" || echo "its own CA" ))" ;;
  3) say "TLS:           in front; trusted: $trusted_ext" ;;
esac
say "Load balancer: $lb"
say "Upstream:      ${upstream:-demo site}"
[ -z "$extnet" ] || say "Joins network: $extnet"
if [ "$publish" = y ]; then
  say "Ports:         $bind:$http_port$( [ "$tlsmode" = 3 ] || echo ", $bind:$https_port")"
else
  say "Ports:         none published"
fi
say "Site names:    ${hosts:-any}"
[ "$redis" = none ] || say "Redis:         $redis"
say "Dashboard:     $dashboard$( [ "$dashboard" = y ] && echo " ($dash_host)")"
say "tempeh.yaml:   $( [ "$writecfg" = y ] && echo "config/tempeh/tempeh.yaml, tempeh writes changes into it" || echo "config/tempeh.yaml, read-only for tempeh")"
say "GeoIP:         $geoip   kernel: $enforcer   alerts: $notify   monitoring: $monitoring"
docs_where=
[ "$dashboard" = n ] || docs_where="in the dashboard under docs/"
[ "$docs" = n ] || docs_where="${docs_where:+$docs_where, and }https://$docs_host"
say "Docs:          ${docs_where:-none (no dashboard)}"
say "Image:         $image"
say ""
yesno go "Write compose.yml, config/ and .env?" y
[ "$go" = y ] || { say "Nothing written."; exit 0; }

# ---- writing -----------------------------------------------------------------

stamp=$(date +%Y%m%d-%H%M%S)
keep() { # back up a file before it is replaced
  if [ -f "$1" ]; then cp "$1" "$1.bak-$stamp"; say "kept the old $1 as $1.bak-$stamp"; fi
}
mkdir -p config

# replace FILE OLD NEW: the line that starts with OLD becomes NEW. OLD must
# start exactly one line, or deploy/tempeh.yaml changed under this script.
replace() {
  _n=$(awk -v old="$2" 'index($0, old) == 1 { n++ } END { print n + 0 }' "$1")
  if [ "$_n" != 1 ]; then
    say "setup: deploy/tempeh.yaml changed: '$2' starts $_n lines, not 1" >&2
    exit 1
  fi
  awk -v old="$2" -v new="$3" 'index($0, old) == 1 { print new; next } { print }' "$1" > "$1.tmp"
  mv "$1.tmp" "$1"
}

# tempeh.yaml: the image's configuration with your answers, in a folder of
# its own when tempeh writes it (config/tempeh/), else config/tempeh.yaml.
if [ "$writecfg" = y ]; then cfg=config/tempeh/tempeh.yaml; mkdir -p config/tempeh; else cfg=config/tempeh.yaml; fi
keep $cfg
{
  say "# Written by setup.sh on $(date '+%Y-%m-%d %H:%M') from deploy/tempeh.yaml. Change"
  say "# it as you like; setup.sh writes it anew (keeping a backup) when run again,"
  say "# which takes the dashboard's changes in it back out: see the backup."
  cat deploy/tempeh.yaml
} > $cfg
[ "$writecfg" = y ] || replace $cfg 'write_config: auto' 'write_config: off           # setup.sh: tempeh.yaml is mounted read-only'
if [ "$tlsmode" != 1 ]; then
  replace $cfg '  https: ":8443"' '  https: ""               # TLS ends in front of tempeh'
elif [ -n "$certs" ]; then
  if [ -d "$certs/live" ]; then tlsdir=/certs/live; else tlsdir=/certs; fi
  replace $cfg '  dir: ""' "  dir: $tlsdir"
  replace $cfg '  self_signed: true' '  self_signed: false'
fi
replace $cfg 'upstream: "http://nginx:80"' "upstream: \"${upstream:-http://demo:80}\"   # or TEMPEH_UPSTREAM"
replace $cfg 'upstream_tls_verify: full' "upstream_tls_verify: $verify"
[ "$sni" = n ] || replace $cfg 'upstream_sni_from_host: false' 'upstream_sni_from_host: true'
[ -z "$hosts" ] || replace $cfg 'hosts: []' "hosts: $(yaml_list "$hosts")"
if [ "$dashboard" = y ]; then
  replace $cfg '  listen: ""              # e.g. ":9100"' '  listen: ":9100"'
  replace $cfg '  hosts: []               # e.g. [tempeh.example.com]' "  hosts: $(yaml_list "$dash_host")"
  if [ "$dash_actions" = y ]; then
    replace $cfg '  actions: false' '  actions: true'
  fi
fi
if [ "$geoip" = y ]; then
  replace $cfg '  database: ""' '  database: /data/dbip-country-lite.mmdb'
  replace $cfg '  # asn_database: /data/dbip-asn-lite.mmdb' '  asn_database: /data/dbip-asn-lite.mmdb'
fi
[ "$cloudflare" = n ] || replace $cfg '  header: ""' '  header: CF-IPCountry'
# The dashboard's docs link goes to the documentation site of its own,
# when there is one; else to what the dashboard serves under docs/.
if [ "$docs" = y ]; then
  docs_url="https://$docs_host/"
  replace $cfg '  docs_url: "https://github.com/0x3e4/tempeh#readme"' "  docs_url: \"$docs_url\"  # the header's docs link (TEMPEH_DASHBOARD_DOCS_URL); \"\" hides it"
fi
if [ -n "$docs_host" ]; then
  {
    say ""
    say "# The documentation (the docs service in compose.yml), written by setup.sh."
    say "routes:"
    say "  $docs_host:"
    say "    upstream: \"http://docs:80\""
  } >> $cfg
fi

# What the workers trust to tell them the client's address.
proxy_protocol=false
trusted=
case $lb in
  haproxy|nginx|traefik) proxy_protocol=true; trusted=$lbip ;;
  caddy) trusted=$lbip ;;
esac
if [ -n "$trusted_ext" ]; then
  trusted=$(echo "${trusted:+$trusted,}$trusted_ext" | tr -d ' ')
fi

# tempeh.yaml is done: where tempeh writes it, hand its folder over. tempeh
# runs as 65532 in the image: it owns the folder, your group may edit the
# file, and the setgid bit keeps that group on the files tempeh writes in
# place of it.
if [ "$writecfg" = y ]; then
  _g=$(id -g)
  if [ "$(id -u)" = 0 ]; then _do=
  elif ! command -v sudo >/dev/null 2>&1; then _do=none
  elif [ -n "$defaults" ]; then _do="sudo -n" # no password prompt to wait on
  else _do=sudo; fi
  if [ "$_do" = none ] || ! $_do chown -R "65532:$_g" config/tempeh 2>/dev/null || ! $_do chmod 2770 config/tempeh || ! $_do chmod 0660 $cfg; then
    say "setup: could not hand config/tempeh/ to tempeh (uid 65532). Run:"
    say "  sudo chown -R 65532:$_g config/tempeh && sudo chmod 2770 config/tempeh && sudo chmod 0660 $cfg"
    say "Until then tempeh keeps the dashboard's changes in its data volume."
  fi
fi

# The load balancer's configuration.
case $lb in
  haproxy)
    keep config/haproxy.cfg
    {
      say "# HAProxy for $names, written by setup.sh; see deploy/lb/haproxy.cfg."
      sed -n '/^global/,/^frontend http$/p' deploy/lb/haproxy.cfg | sed '$d'
      say "frontend http"
      say "    bind :8080"
      say "    default_backend tempeh_http"
      if [ "$tlsmode" = 1 ]; then
        say ""
        say "frontend https"
        say "    bind :8443"
        say "    default_backend tempeh_https"
      fi
      for b in http https; do
        [ "$b" = http ] || [ "$tlsmode" = 1 ] || continue
        port=8080
        [ "$b" = http ] || port=8443
        say ""
        say "backend tempeh_$b"
        say "    balance source"
        say "    hash-type consistent"
        say "    option httpchk"
        say "    http-check send meth GET uri /healthz"
        say "    default-server send-proxy-v2 check port 9000 inter 1s fall 1 rise 2 resolvers docker init-addr last,libc,none"
        for n in $names; do say "    server ${n#tempeh-} $n:$port"; done
      done
    } > config/haproxy.cfg
    ;;
  nginx)
    keep config/nginx.conf
    {
      say "# nginx (stream) for $names, written by setup.sh; see deploy/lb/nginx.conf."
      say "# The stream module answers no HTTP of its own: it names neither itself nor its version."
      say "worker_processes auto;"
      say "events { worker_connections 4096; }"
      say "stream {"
      say "    resolver 127.0.0.11 valid=5s ipv6=off;"
      for b in http https; do
        [ "$b" = http ] || [ "$tlsmode" = 1 ] || continue
        port=8080
        [ "$b" = http ] || port=8443
        say "    upstream tempeh_$b {"
        say "        zone tempeh_$b 64k;"
        say "        hash \$remote_addr consistent;"
        for n in $names; do say "        server $n:$port resolve max_fails=1 fail_timeout=5s;"; done
        say "    }"
      done
      say "    proxy_protocol        on;"
      say "    proxy_connect_timeout 500ms;"
      say "    proxy_timeout         10m;"
      say "    server { listen 8080; proxy_pass tempeh_http; }"
      [ "$tlsmode" != 1 ] || say "    server { listen 8443; proxy_pass tempeh_https; }"
      say "}"
    } > config/nginx.conf
    ;;
  traefik)
    keep config/traefik.yml
    keep config/traefik-dynamic.yml
    cp deploy/lb/traefik.yml config/traefik.yml
    {
      say "# Traefik routes for $names, written by setup.sh; see deploy/lb/traefik-dynamic.yml."
      sed -n '/^tcp:/,/^  services:/p' deploy/lb/traefik-dynamic.yml
      for b in http https; do
        port=8080
        [ "$b" = http ] || port=8443
        say "    tempeh-$b:"
        say "      loadBalancer:"
        say "        serversTransport: proxy"
        say "        servers:"
        for n in $names; do say "          - address: \"$n:$port\""; done
      done
    } > config/traefik-dynamic.yml
    ;;
  caddy)
    keep config/Caddyfile
    {
      say "# Caddy for $names, written by setup.sh; see deploy/lb/Caddyfile."
      if [ -n "$acme_email" ]; then
        say "{"
        say "	email $acme_email"
        say "}"
        say ""
      fi
      printf '%s {\n' "$(printf '%s' "$hosts" | tr ',' ' ' | sed 's/  */ /g; s/^ //; s/ $//; s/ /, /g')"
      [ "$caddytls" = 1 ] || say "	tls internal"
      say "	header -Server"
      say "	header -Via"
      upstreams=
      for n in $names; do upstreams="$upstreams $n:8080"; done
      say "	reverse_proxy$upstreams {"
      say "		lb_policy client_ip_hash"
      say "		lb_try_duration 2s"
      say "		health_uri /healthz"
      say "		health_port 9000"
      say "		health_interval 1s"
      say "	}"
      say "}"
    } > config/Caddyfile
    ;;
esac

# Secrets go to .env, which compose reads and git ignores.
redis_pass=
if [ "$redis" = here ] || [ "$redis" = local ]; then
  redis_pass=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
  redis_url="redis://:$redis_pass@valkey:6379/0"
fi
if [ "$monitoring" = y ]; then
  keep config/prometheus.yml
  targets=
  for n in $names; do targets="${targets:+$targets, }\"$n:9000\""; done
  {
    say "# Written by setup.sh: one target per worker; sum() across instances."
    say "global:"
    say "  scrape_interval: 15s"
    say "scrape_configs:"
    say "  - job_name: tempeh"
    say "    static_configs:"
    say "      - targets: [$targets]"
  } > config/prometheus.yml
fi

# Other settings in an existing .env stay.
keep .env
(
  umask 077 # private from the first byte, not only after the chmod
  {
    if [ -f .env ]; then
      grep -v -e '^TEMPEH_REDIS_URL=' -e '^VALKEY_PASSWORD=' -e '^APPRISE_URLS=' -e '^TEMPEH_DASHBOARD_USER_HEADER=' -e '^# Written by setup.sh' .env || true
    fi
    say "# Written by setup.sh: secrets and settings for compose.yml. Keep this file private."
    [ -z "$redis_url" ] || say "TEMPEH_REDIS_URL=$redis_url"
    [ -z "$redis_pass" ] || say "VALKEY_PASSWORD=$redis_pass"
    [ "$notify" = n ] || say "APPRISE_URLS=$apprise_urls"
    [ -z "$dash_user" ] || say "TEMPEH_DASHBOARD_USER_HEADER=$dash_user"
  } > .env.new
)
mv .env.new .env
chmod 600 .env

# compose.yml
keep compose.yml
{
  say "# Written by setup.sh on $(date '+%Y-%m-%d %H:%M'). Run ./setup.sh again to change it;"
  say "# compose.yml.example is the annotated reference."
  say ""
  say "x-tempeh: &tempeh"
  if [ "$image" = build ]; then
    say "  build: ."
    say "  image: tempeh:local"
  else
    say "  image: $image"
  fi
  say "  environment: &tempeh-env"
  [ "$writecfg" = n ] || say "    TEMPEH_CONFIG: /config/tempeh.yaml"
  say "    TEMPEH_UPSTREAM: ${upstream:-http://demo:80}"
  say "    TEMPEH_UPSTREAM_TLS_VERIFY: \"$verify\""
  say "    TEMPEH_PROXY_PROTOCOL: \"$proxy_protocol\""
  [ -z "$trusted" ] || say "    TEMPEH_TRUSTED_PROXIES: \"$trusted\""
  [ -z "$redis_url" ] || say "    TEMPEH_REDIS_URL: \${TEMPEH_REDIS_URL}"
  [ "$notify" = n ] || say "    TEMPEH_APPRISE_URL: http://apprise:8000"
  [ "$dashboard" = n ] || say "    TEMPEH_DASHBOARD_USER_HEADER: \${TEMPEH_DASHBOARD_USER_HEADER:-} # in .env; empty: changes are by \"dashboard\""
  say "  volumes:"
  if [ "$writecfg" = y ]; then
    say "    - ./config/tempeh:/config # tempeh writes the dashboard's changes into tempeh.yaml here"
  else
    say "    - ./config/tempeh.yaml:/etc/tempeh/tempeh.yaml:ro"
  fi
  say "    - ./policies:/etc/tempeh/policies:ro # edit, then \`tempeh ctl reload\`"
  say "    - ./rules/sigma/local:/etc/tempeh/rules/sigma/local:ro"
  say "    - tempeh-data:/data"
  [ -z "$certs" ] || say "    - $certs:/certs:ro"
  say "  read_only: true"
  say "  cap_drop: [ALL]"
  say "  security_opt: [\"no-new-privileges:true\"]"
  say "  restart: unless-stopped"
  say "  stop_grace_period: 30s # listen.drain (5s), then requests in flight"
  say "  healthcheck:"
  say "    test: [\"CMD\", \"tempeh\", \"health\"]"
  say "    interval: 15s"
  say "    timeout: 3s"
  say "    start_period: 2m"
  say "    start_interval: 1s"
  case $upstream in *host.docker.internal*) say "  extra_hosts: [\"host.docker.internal:host-gateway\"]" ;; esac
  say "  networks: [tempeh$( [ -z "$extnet" ] || echo ", $extnet")]"
  say ""
  say "services:"
  i=0
  for n in $names; do
    l=${n#tempeh-}
    say "  $n:"
    say "    <<: *tempeh"
    node=
    if [ "$mode" = 2 ]; then node=$l; elif [ "$mode" = 3 ]; then node="$prefix-$l"; fi
    if [ -n "$node" ]; then
      say "    environment:"
      say "      <<: *tempeh-env"
      say "      TEMPEH_NODE: $node"
    fi
    deps=
    [ -n "$upstream" ] || deps=demo
    { [ "$redis" = here ] || [ "$redis" = local ]; } && deps="${deps:+$deps, }valkey"
    [ -z "$deps" ] || say "    depends_on: [$deps]"
    say "    ports:"
    say "      - \"127.0.0.1:$((9000 + i)):9000\" # admin API: this host only"
    [ "$dashboard" = n ] || say "      - \"127.0.0.1:$((9100 + i)):9100\" # dashboard: for your login proxy"
    if [ "$lb" = none ] && [ "$publish" = y ]; then
      say "      - \"$bind:$http_port:8080\""
      [ "$tlsmode" != 1 ] || say "      - \"$bind:$https_port:8443\""
    fi
    i=$((i + 1))
  done
  if [ "$lb" != none ]; then
    say ""
    say "  lb:"
    case $lb in
      haproxy)
        say "    image: haproxy:3.4.7-alpine"
        say "    volumes: [\"./config/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro\"]"
        ;;
      nginx)
        say "    image: nginx:1.31.9-alpine-slim"
        say "    volumes: [\"./config/nginx.conf:/etc/nginx/nginx.conf:ro\"]"
        ;;
      traefik)
        say "    image: traefik:v3.7.17"
        say "    volumes:"
        say "      - ./config/traefik.yml:/etc/traefik/traefik.yml:ro"
        say "      - ./config/traefik-dynamic.yml:/etc/traefik/dynamic.yml:ro"
        ;;
      caddy)
        say "    image: caddy:2.11.7-alpine"
        say "    volumes:"
        say "      - ./config/Caddyfile:/etc/caddy/Caddyfile:ro"
        say "      - caddy-data:/data"
        say "      - caddy-config:/config"
        ;;
    esac
    if [ "$publish" = y ]; then
      say "    ports:"
      if [ "$lb" = caddy ]; then
        say "      - \"$bind:$http_port:80\""
        say "      - \"$bind:$https_port:443\""
        say "      - \"$bind:$https_port:443/udp\" # HTTP/3"
      else
        say "      - \"$bind:$http_port:8080\""
        [ "$tlsmode" != 1 ] || say "      - \"$bind:$https_port:8443\""
      fi
    fi
    say "    networks:"
    say "      tempeh:"
    say "        ipv4_address: $lbip # trusted by the workers"
    [ -z "$extnet" ] || say "      $extnet: {}"
    say "    restart: unless-stopped"
    say "    depends_on: [$(echo $names | sed 's/ /, /g')]"
  fi
  if [ -z "$upstream" ]; then
    say ""
    say "  demo: # the demo site; set TEMPEH_UPSTREAM to yours and remove it"
    say "    image: nginx:1.31.9-alpine-slim"
    say "    volumes: [\"./deploy/nginx.conf:/etc/nginx/conf.d/default.conf:ro\"]"
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
  fi
  if [ "$redis" = here ] || [ "$redis" = local ]; then
    say ""
    say "  valkey: # the state the workers share"
    say "    image: valkey/valkey:9.1.3-alpine"
    say "    command: [\"valkey-server\", \"--requirepass\", \"\${VALKEY_PASSWORD}\", \"--save\", \"60\", \"1\"]"
    say "    volumes: [\"valkey-data:/data\"]"
    [ "$redis" != here ] || say "    ports: [\"$redis_bind:6379:6379\"] # for the workers on the other hosts"
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
  fi
  if [ "$enforcer" = y ]; then
    urls=
    i=0
    for n in $names; do urls="${urls:+$urls,}http://127.0.0.1:$((9000 + i))"; i=$((i + 1)); done
    say ""
    say "  enforcer: # drops escalated clients in this host's kernel (nftables)"
    if [ "$image" = build ]; then
      say "    build: {context: ., target: enforcer}"
      say "    image: tempeh-enforcer:local"
    else
      say "    image: ${image%:*}-enforcer:${image##*:} # build: docker build --target enforcer"
    fi
    say "    network_mode: host"
    say "    user: \"0:65532\""
    say "    cap_drop: [ALL]"
    say "    cap_add: [NET_ADMIN]"
    say "    read_only: true"
    say "    volumes: [\"tempeh-data:/data:ro\"]"
    say "    command: [\"-url\", \"$urls\", \"-token-file\", \"/data/read.token\", \"-ports\", \"$http_port,$https_port\"]"
    say "    restart: unless-stopped"
    say "    depends_on: [$(echo $names | sed 's/ /, /g')]"
  fi
  if [ "$monitoring" = y ]; then
    say ""
    say "  prometheus:"
    say "    image: prom/prometheus:v3.15.1"
    say "    volumes: [\"./config/prometheus.yml:/etc/prometheus/prometheus.yml:ro\"]"
    say "    ports: [\"127.0.0.1:9090:9090\"]"
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
    say "    depends_on: [$(echo $names | sed 's/ /, /g')]"
    say ""
    say "  grafana: # http://127.0.0.1:3000, admin / admin: change it at the first login"
    say "    image: grafana/grafana:12.4.14"
    say "    environment:"
    say "      GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH: /var/lib/grafana/dashboards/tempeh.json"
    say "    volumes:"
    say "      - ./deploy/monitoring/grafana/provisioning:/etc/grafana/provisioning:ro"
    say "      - ./deploy/monitoring/grafana/dashboards:/var/lib/grafana/dashboards:ro"
    say "      - grafana-data:/var/lib/grafana"
    say "    ports: [\"127.0.0.1:3000:3000\"]"
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
    say "    depends_on: [prometheus]"
  fi
  if [ "$docs" = y ]; then
    say ""
    say "  docs: # the documentation, built from README.md; see scripts/docs.sh"
    say "    build: {context: ., target: docs}"
    say "    image: tempeh-docs:local"
    say "    networks: [tempeh] # served through tempeh as $docs_host"
    say "    restart: unless-stopped"
  fi
  if [ "$notify" = y ]; then
    say ""
    say "  apprise: # turns tempeh's alerts into messages"
    say "    image: caronc/apprise:2.0.2"
    say "    environment:"
    say "      APPRISE_STATELESS_URLS: \${APPRISE_URLS}"
    say "      APPRISE_STATEFUL_MODE: disabled"
    say "      IPV4_ONLY: \"yes\""
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
  fi
  say ""
  say "networks:"
  say "  tempeh:"
  say "    ipam:"
  say "      config:"
  say "        - subnet: $subnet"
  say "          ip_range: $net3.128/25 # the containers; .10 is the load balancer's"
  if [ -n "$extnet" ]; then
    say "  $extnet:"
    say "    external: true"
  fi
  say ""
  say "volumes:"
  say "  tempeh-data:"
  [ "$lb" != caddy ] || { say "  caddy-data:"; say "  caddy-config:"; }
  [ "$monitoring" = n ] || say "  grafana-data:"
  { [ "$redis" = here ] || [ "$redis" = local ]; } && say "  valkey-data:"
  true
} > compose.yml

# ---- done ----------------------------------------------------------------------

say ""
say "Wrote compose.yml, config/ and .env."
if have_docker && docker compose version >/dev/null 2>&1; then
  if docker compose config -q 2>/dev/null; then
    say "docker compose checked compose.yml: fine."
  else
    say "docker compose does not accept compose.yml:"
    docker compose config -q || true
  fi
fi
section "Next"
step=1
next() { say "$step. $*"; step=$((step + 1)); }
if [ "$image" = build ]; then
  next "Build and start:         docker compose up -d --build"
else
  next "Start:                   docker compose up -d"
fi
[ "$geoip" = n ] || next "Get the GeoIP databases: docker compose exec $first tempeh geoip sync   (then monthly)"
next "Watch the decisions:     docker compose exec $first tempeh ctl events"
[ "$monitoring" = n ] || next "Grafana:                 http://127.0.0.1:3000 (admin / admin; change it at the first login)"
[ "$docs" = n ] || next "Documentation:           https://$docs_host (point its DNS at this host)"
if [ "$dashboard" = y ]; then
  next "Point your login proxy for $dash_host at 127.0.0.1:9100 (the dashboard of $first),"
  say "   or at http://$first:9100 from a container on $( [ -n "$extnet" ] && echo "$extnet" || echo "tempeh's network")."
fi
if [ "$workers" -gt 1 ]; then
  next "Update without downtime: scripts/rollout.sh"
fi
if [ "$redis" = here ]; then
  next "On the other hosts, run ./setup.sh, choose \"Cluster across hosts\" and give them"
  say "   this Redis URL (it is also in .env): redis://:$redis_pass@$redis_bind:6379/0"
fi
[ "$tlsmode" != 1 ] || [ -n "$certs" ] || next "The certificate is self-signed: browsers warn. Run ./setup.sh again with your certificate folder when you have one."
