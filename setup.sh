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
_eof=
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
  IFS= read -r _reply || { _reply=; _eof=yes; } # no more answers: the defaults, and no asking again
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
    [ -z "$defaults$_eof" ] || exit 2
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
    [ -z "$defaults$_eof" ] || exit 2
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
    [ -z "$defaults$_eof" ] || exit 2
  done
}

# A comma-separated answer as a YAML list: "a.example.com, *.example.org"
# becomes [a.example.com, "*.example.org"].
yaml_list() {
  printf '%s' "$1" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -v '^$' |
    awk 'BEGIN { printf "[" } { if (NR > 1) printf ", "; if ($0 ~ /^[A-Za-z0-9.:\/-]+$/) printf "%s", $0; else printf "\"%s\"", $0 } END { printf "]" }'
}

# hidden VAR PROMPT: a secret, not shown while it is typed or pasted.
hidden() {
  printf '%s: ' "$2"
  _tty=
  if [ -t 0 ]; then _tty=y; stty -echo; trap 'stty echo; exit 130' INT TERM; fi
  IFS= read -r _reply || { _reply=; _eof=yes; }
  [ -z "$_tty" ] || { stty echo; trap - INT TERM; say ""; }
  eval "$1=\$_reply"
}

# edge_at CDN: what a list for tempeh's bans takes there (edge_push): the two
# ids, how they are written, and the file its token goes to. At AWS the list is
# an IP set, and the other id is that of a second one, for IPv6.
edge_at() {
  edge_at=$1 edge_cdn=$1 edge_file_key=token_file edge_token_is=token
  case $1 in
    cloudflare)
      edge_name=Cloudflare edge_of=account edge_is=list
      edge_of_key=account_id edge_key=list_id edge_pat='[0-9a-f]\{32\}'
      edge_file=cloudflare-lists ;;
    fastly)
      edge_name=Fastly edge_of=service edge_is=ACL
      edge_of_key=service_id edge_key=acl_id edge_pat='[0-9A-Za-z]\{15,40\}'
      edge_file=fastly-acl ;;
    cloudfront)
      edge_cdn=aws_waf edge_name="AWS WAF" edge_is="IP set"
      edge_of_key=ipv6_set edge_key=ipv4_set
      edge_pat='arn:aws[a-z-]*:wafv2:[a-z0-9-]\{5,40\}:[0-9]\{12\}:[a-z]*/ipset/[0-9A-Za-z_-]*/[0-9a-f-]\{36\}'
      edge_file=aws-waf edge_file_key=credentials_file edge_token_is=key ;;
  esac
}

# edge_names LIST OTHER: what tempeh calls the list: of AWS's IP sets their names,
# else its id.
edge_names() {
  case $1 in
    arn:*)
      _n=${1%/*} _n=${_n##*/}
      _n6=${2%/*} _n6=${_n6##*/}
      printf '%s' "$_n${_n6:+ + $_n6}" ;;
    *) printf '%s' "$1" ;;
  esac
}

# edge_id VAR PROMPT DEFAULT: an id at the CDN edge_at named; empty: none.
edge_id() {
  while :; do
    ask _id "$2" "$3"
    _id=$(printf '%s' "$_id" | tr -d ' "')
    [ "$edge_cdn" != cloudflare ] || _id=$(printf '%s' "$_id" | tr 'A-F' 'a-f')
    [ -n "$_id" ] || break
    if printf '%s' "$_id" | grep -qx "$edge_pat"; then
      case $cdn:$_id in
        *:"$3") break ;;
        none:*:global/*) say "That IP set is for CloudFront. A load balancer takes one of its own region." ;;
        none:*) break ;;
        *:regional/*) say "That IP set is for load balancers. CloudFront takes one of the scope Global (CloudFront)." ;;
        *:arn:aws:wafv2:us-east-1:*) break ;;
        *:arn:aws:*) say "The IP sets for CloudFront are in us-east-1." ;;
        *) break ;;
      esac
    else
      case $edge_at in
        cloudflare) say "That is no id of Cloudflare's: 32 characters, 0-9 and a-f." ;;
        fastly) say "That is no id of Fastly's: about 22 letters and digits, not a name." ;;
        cloudfront) say "That is no ARN of an IP set: arn:aws:wafv2:us-east-1:<account>:global/ipset/<name>/<id>." ;;
      esac
    fi
    [ -z "$defaults$_eof" ] || exit 2
  done
  eval "$1=\$_id"
}

# edge_had KEY PATTERN: what KEY of edge_push is in the tempeh.yaml that is
# there from before, if it is as PATTERN.
edge_had() {
  _f=$(ls -t config/tempeh/tempeh.yaml config/tempeh.yaml 2>/dev/null | head -n 1)
  [ -r "$_f" ] || return 0
  sed -n '/^edge_push:/,/^[a-z]/p' "$_f" | grep -v '^ *#' |
    sed -n "s|.*[ {]$1: *[\"']\{0,1\}\($2\).*|\1|p" | head -n 1
}

# edge_key_new: an access key of AWS's into edge_token, as the file for it is
# to be; empty: none.
edge_key_new() {
  while :; do
    ask _id "The access key's id (empty: $( [ -s config/$edge_file ] && echo "keep the one in config/$edge_file" || echo "leave it out for now"))" ""
    _id=$(printf '%s' "$_id" | tr -d ' \t\r')
    edge_token=
    [ -n "$_id" ] || return 0
    if printf '%s' "$_id" | grep -qx 'AKIA[A-Z0-9]\{12,124\}'; then break; fi
    say "That is no id of an access key: AKIA and 16 letters and digits, all capital."
    [ -z "$_eof" ] || exit 2
  done
  while :; do
    hidden _secret "Its secret"
    _secret=$(printf '%s' "$_secret" | tr -d ' \t\r')
    if printf '%s' "$_secret" | grep -qx '[A-Za-z0-9/+=]\{30,128\}'; then break; fi
    say "That is no secret of an access key: 40 letters, digits, / and +."
    [ -z "$_eof" ] || exit 2
  done
  edge_token="[default]
aws_access_key_id = $_id
aws_secret_access_key = $_secret
"
  _secret=
}

have_docker() { command -v docker >/dev/null 2>&1; }

# addrs_ok ANSWER: addresses and ranges only (a CDN's name is no answer
# here: it would trust its ranges without the proof setup.sh sets up).
addrs_ok() {
  case $1 in *[!0-9A-Fa-f.:/,\ ]*) return 1 ;; esac
  case $1 in *[0-9]*) return 0 ;; esac
  return 1
}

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

# ---- 2. a CDN in front -------------------------------------------------------

section "CDN"
choose cdnpick "Is a CDN in front of this host?" 1 \
  "No. Visitors connect to this host, or to a proxy of your own." \
  "Cloudflare." \
  "Amazon CloudFront." \
  "Fastly." \
  "Bunny." \
  "Another (Akamai, ...). You give its addresses; tempeh trusts them without a proof."
case $cdnpick in
  1) cdn=none; cdn_name= ;;
  2) cdn=cloudflare; cdn_name=Cloudflare ;;
  3) cdn=cloudfront; cdn_name=CloudFront ;;
  4) cdn=fastly; cdn_name=Fastly ;;
  5) cdn=bunny; cdn_name=Bunny ;;
  6) cdn=other; cdn_name="the CDN" ;;
esac
# cdn_tls: how the CDN reaches this host: http, https (any certificate) or
# valid (a certificate it checks).
cdn_tls=
cdn_trusted= # the CDN by name, or its addresses
trusted_ext= # a proxy of your own in front
ownproxy=n
lock=n
proof=n # y: a CDN tempeh knows by name, with a secret of its own
proof_in= # the secret of the first host, for another host of the cluster
if [ "$cdn" = cloudflare ]; then
  say ""
  say "Cloudflare's SSL/TLS mode decides how it reaches this host (SSL/TLS -> Overview)."
  choose cfmode "Which mode do these sites use?" 3 \
    "Off or Flexible: over plain HTTP. The proof would cross the internet readable: prefer Full (strict)." \
    "Full: over HTTPS, any certificate (tempeh's self-signed one will do)." \
    "Full (strict): over HTTPS with a valid certificate (Let's Encrypt, or a Cloudflare Origin CA certificate). Recommended." \
    "Strict (SSL-Only Origin Pull): as Full (strict), and always over HTTPS."
  case $cfmode in 1) cdn_tls=http ;; 2) cdn_tls=https ;; *) cdn_tls=valid ;; esac
elif [ "$cdn" != none ]; then
  choose cdnmode "How does the CDN reach this host?" 1 \
    "Over HTTPS, checking the certificate. Recommended." \
    "Over HTTPS, any certificate (tempeh's self-signed one will do)." \
    "Over plain HTTP. What it passes on, the proof too, crosses the internet readable."
  case $cdnmode in 1) cdn_tls=valid ;; 2) cdn_tls=https ;; 3) cdn_tls=http ;; esac
fi
case $cdn in
  none) ;;
  other)
    while :; do
      ask cdn_trusted "The CDN's addresses its requests to you come from, comma-separated IPs or CIDRs" ""
      addrs_ok "$cdn_trusted" && break
      say "tempeh needs its addresses or ranges (such as 192.0.2.0/24): without, it would see the CDN as the client."
      [ -z "$defaults$_eof" ] || exit 2
    done
    ;;
  *)
    cdn_trusted=$cdn
    proof=y
    say ""
    say "tempeh knows $cdn_name's addresses. Its other customers send from them too,"
    say "so your $cdn_name sets a header with a secret on every request it passes on, and"
    say "tempeh takes its word about the visitor only with it. setup.sh makes the"
    say "secret (config/cdn-proof) and says where to set the header at the end."
    # Workers on several hosts need the one secret the CDN sets.
    if [ "$mode" = 3 ] && [ ! -s config/cdn-proof ] && [ -z "$defaults" ]; then
      say ""
      say "Every host needs the same secret: $cdn_name sets one value."
      while :; do
        hidden proof_in "Paste config/cdn-proof of the first host (empty: this is the first host)"
        case $proof_in in
          '') break ;;
          *[!0-9a-fA-F]*) ;;
          *) [ ${#proof_in} -ge 24 ] && break ;;
        esac
        say "That is not the secret setup.sh makes: 64 characters, 0-9 and a-f."
        [ -z "$_eof" ] || exit 2
      done
    fi
    ;;
esac
if [ "$cdn" != none ]; then
  yesno ownproxy "Does a proxy of your own stand between the CDN and tempeh (it ends TLS)?" n
  if [ "$ownproxy" = n ]; then
    yesno lock "Refuse requests that go round the CDN, straight to this host (origin_lock)?" y
  else
    say "tempeh takes what your proxy passes on as passed on by it: let only the CDN's"
    say "addresses reach your proxy, as tempeh cannot tell the requests that went round."
  fi
fi

# Bans at the CDN (edge_push): the ids of a list and a token that may change
# it. It starts as a dry run. edge_was is the list the tempeh.yaml that is there
# from before names, wherever that is.
edge=n
edge_mode=dry_run
edge_token= # a new one; empty: config/$edge_file is there
edge_had_mode=$(edge_had mode '[a-z_]*')
for _c in cloudflare fastly cloudfront; do
  edge_at $_c
  edge_was=$(edge_had $edge_key "$edge_pat")
  edge_had_account=$(edge_had $edge_of_key "$edge_pat")
  [ -z "$edge_was" ] || break
done
edge_was_cdn=
[ -z "$edge_was" ] || edge_was_cdn=$edge_at
edge_was_name=$edge_name
edge_ask=n
edge_for=$cdn
# AWS's load balancers block by IP sets too, with no CDN in front.
case $cdn$edge_was in none*:regional/*) edge_for=cloudfront ;; esac
case $edge_for in cloudflare|fastly|cloudfront) edge_ask=y ;; esac
# tempeh keeps one list: the bans have to be off it before it takes one at
# another CDN.
if [ "$edge_ask" = y ] && [ -n "$edge_was" ] && [ "$edge_was_cdn" != "$edge_for" ]; then
  say ""
  say "tempeh.yaml names a list of bans at $edge_was_name: $(edge_names "$edge_was" "$edge_had_account"). tempeh keeps"
  say "one list, and takes its bans off this one before it takes another."
  yesno edge_left "Does \"tempeh ctl status\" still name that list?" y
  if [ "$edge_left" = y ]; then
    edge_ask=n
    say "Then it is emptied first. Run setup.sh again when the status no longer names it."
  else
    edge_was= edge_had_account= edge_had_mode=
  fi
fi
if [ "$edge_ask" = y ]; then
  edge_at $edge_for
  say ""
  say "$edge_name can refuse banned addresses itself: tempeh keeps a list of them there,"
  case $edge_for in
    cloudflare)
      say "and a rule of yours blocks who is on it. For that you need an empty IP list of"
      say "your account with \"tempeh\" in its name, and an API token that may change lists" ;;
    fastly)
      say "and VCL of yours blocks who is on it. For that you need an empty ACL in the"
      say "service's active version with \"tempeh\" in its name, and an API token for it" ;;
    cloudfront)
      say "and a rule of yours in the web ACL blocks who is in it. For that you need an empty"
      say "IP set for IPv4 with \"tempeh\" in its name, one for IPv6 if your site has IPv6,"
      say "and an access key that may read and change these two and nothing else" ;;
  esac
  say "(docs/blocking-at-the-cdn.md). It starts as a dry run, which writes nothing."
  yesno edge "Set it up now?" "$( [ -n "$edge_was" ] && [ "$edge_had_mode" != off ] && echo y || echo n)"
  edge_asked=$edge
  if [ "$edge" = y ]; then
    edge_list= edge_account=
    if [ "$edge_at" = cloudfront ]; then
      edge_id edge_list "The ARN of the IP set for IPv4 (empty: leave it out for now)" "$edge_was"
      [ -z "$edge_list" ] || edge_id edge_account "The ARN of the one for IPv6 (empty: none, and such bans stay in tempeh)" "$edge_had_account"
      while [ -n "$edge_account" ] && { [ "$edge_account" = "$edge_list" ] || [ "${edge_account%/ipset/*}" != "${edge_list%/ipset/*}" ]; }; do
        say "Name another set than for IPv4, of the same account, region and scope."
        [ -z "$defaults$_eof" ] || exit 2
        edge_id edge_account "The ARN of the one for IPv6 (empty: none)" ""
      done
    else
      edge_id edge_account "The $edge_of's id (empty: leave it out for now)" "$edge_had_account"
      [ -z "$edge_account" ] || edge_id edge_list "The $edge_is's id (empty: leave it out for now)" "$edge_was"
    fi
    [ -n "$edge_list" ] || edge=n
  fi
  if [ "$edge$edge_at" = ycloudfront ] && [ -z "$defaults" ]; then
    edge_key_new
    [ -n "$edge_token" ] || [ -s config/$edge_file ] || edge=n
  fi
  while [ "$edge" = y ] && [ "$edge_at" != cloudfront ] && [ -z "$defaults" ]; do
    if [ -s config/$edge_file ]; then
      hidden edge_token "The API token (empty: keep the one in config/$edge_file)"
      [ -n "$edge_token" ] || break
    else
      hidden edge_token "The API token (empty: leave it out for now)"
      [ -n "$edge_token" ] || { edge=n; break; }
    fi
    edge_token=$(printf '%s' "$edge_token" | tr -d ' \t\r')
    case $edge_token in
      *[!A-Za-z0-9_-]*) ;;
      *) if [ ${#edge_token} -ge 30 ] && [ ${#edge_token} -le 200 ]; then break; fi ;;
    esac
    say "That is no API token: 30 characters or more, letters, digits, _ and -."
    [ -z "$_eof" ] || exit 2
  done
  [ "$edge" = n ] || [ -n "$edge_token" ] || [ -s config/$edge_file ] || edge=n # --defaults, and no token here
  [ "$edge" = "$edge_asked" ] || say "Left out. To set it up later: docs/blocking-at-the-cdn.md."
fi
# Not wanted any more: off, but still named, so that tempeh takes its bans off
# the list. Left out, they would stay there, and the CDN would go on refusing.
if [ "$edge" = n ] && [ -n "$edge_was" ]; then
  edge_at $edge_was_cdn
  if [ -n "$edge_had_account" ] || [ "$edge_at" = cloudfront ] && [ -s config/$edge_file ]; then
    edge=y edge_mode=off edge_account=$edge_had_account edge_list=$edge_was edge_token=
  fi
fi

# ---- 3. TLS ------------------------------------------------------------------

section "TLS"
case $cdn_tls in
  http) tlsmode=3 ;;
  https|valid) tlsmode=1 ;;
  *)
    choose tlsmode "Where should TLS (HTTPS) end?" 1 \
      "At tempeh. It holds the certificates and sees each client's TLS handshake (JA4, the HTTP/2 and TCP fingerprints): the best detection." \
      "At Caddy in front. Caddy gets certificates from Let's Encrypt by itself; tempeh loses the TLS, HTTP/2 and TCP signals." \
      "Somewhere else already (your own reverse proxy). tempeh speaks plain HTTP behind it."
    ;;
esac
[ "$ownproxy" = n ] || tlsmode=3
certs=
caddytls=1
acme_email=
case $tlsmode in
  1)
    say ""
    [ -z "$cdn_tls" ] || say "TLS ends at tempeh, from the CDN: the handshake tempeh sees is the CDN's."
    say "tempeh reads certificates from a folder with one subfolder per site, each with"
    say "fullchain.pem and privkey.pem, as certbot writes them (/etc/letsencrypt)."
    if [ "$cdn_tls" = valid ]; then
      [ "$cdn" != cloudflare ] || say "A Cloudflare Origin CA certificate (SSL/TLS -> Origin Server) will do, in such a subfolder."
      while :; do
        ask certs "Folder with your certificates" ""
        [ -n "$certs" ] && break
        say "The CDN checks the certificate: a self-signed one would fail."
        [ -z "$defaults$_eof" ] || exit 2
      done
    else
      ask certs "Folder with your certificates (empty: a self-signed one$( [ -n "$cdn_tls" ] && echo ", which the CDN takes" || echo ", for testing"))" ""
    fi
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
    # A CDN's addresses are known already; a proxy of your own is asked for.
    while [ "$cdn" = none ] || [ "$ownproxy" = y ]; do
      ask trusted_ext "Addresses of that proxy, comma-separated IPs or CIDRs (tempeh trusts X-Forwarded-For only from them)" ""
      addrs_ok "$trusted_ext" && break
      say "tempeh needs its addresses or ranges (such as 10.0.0.5): without, it would see the proxy as the client."
      [ -z "$defaults$_eof" ] || exit 2
    done
    ;;
esac

# ---- 4. load balancer --------------------------------------------------------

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

# ---- 5. upstream and networks -----------------------------------------------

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
  [ -z "$defaults$_eof" ] || exit 2
done
net3=${subnet%.0/24}
lbip="$net3.10"

# ---- 6. ports and names ------------------------------------------------------

section "Ports and names"
publish=y
if [ "$tlsmode" = 3 ] && { [ "$cdn" = none ] || [ "$ownproxy" = y ]; } && [ -n "$extnet" ]; then
  yesno publish "Publish tempeh's port on this host too? (n: your proxy reaches it over $extnet)" n
fi
http_port=80
https_port=443
caddy_port=443 # where Caddy serves the names: the port browsers use
bind=0.0.0.0
if [ "$publish" = y ]; then
  number http_port "Public HTTP port" 80 1 65535
  if [ "$tlsmode" != 3 ]; then
    number https_port "Public HTTPS port" 443 1 65535
  fi
  # Caddy names its port to browsers (the redirect from http, HTTP/3) and
  # cannot know what Docker publishes it as.
  if [ "$lb" = caddy ] && [ "$https_port" != 443 ]; then
    say "Caddy sends visitors from http to https and has to know the port they use."
    # Let's Encrypt only knocks at 80 and 443: with neither here, they are forwarded.
    typed=y
    [ "$caddytls" != 1 ] || [ "$http_port" = 80 ] || typed=n
    yesno typed "Do they use $https_port, as in https://name:$https_port/ (n: a router forwards 443 to it)?" "$typed"
    if [ "$typed" = y ]; then
      caddy_port=$https_port
      [ "$caddytls" != 1 ] || [ "$http_port" = 80 ] || say "Note: Let's Encrypt checks a name on port 80 or 443. Forward port 80 to $http_port here, or there will be no certificate."
    fi
  fi
  ask bind "Address to listen on (0.0.0.0: all)" "0.0.0.0"
fi
while :; do
  ask hosts "Site names tempeh serves, comma-separated (empty: any name)" ""
  [ "$tlsmode" != 2 ] || [ -n "$hosts" ] && break
  say "Caddy needs the names to get certificates for them."
  [ -z "$defaults" ] || { hosts="shop.example.com"; caddytls=2; break; }
done

# ---- 7. Redis ----------------------------------------------------------------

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
        [ -z "$defaults$_eof" ] || exit 2
      done
      ;;
    2)
      redis=external
      while :; do
        ask redis_url "Redis URL (redis://user:password@host:6379/0, rediss:// for TLS)" ""
        case $redis_url in redis://*|rediss://*) break ;; esac
        say "It starts with redis:// or rediss://."
        [ -z "$defaults$_eof" ] || exit 2
      done
      ;;
    3) redis=local ;;
  esac
fi

# ---- 8. dashboard and extras -------------------------------------------------

section "Dashboard and extras"
yesno dashboard "Turn on the web dashboard? It has no login of its own: put your login proxy (Authentik, oauth2-proxy) in front" n
dash_actions=n
dash_user=
dash_host=
dash_proof=n
if [ "$dashboard" = y ]; then
  ask dash_host "The name you open it under (only that Host is answered)" "tempeh.example.com"
  say ""
  say "Your login proxy can prove itself with a secret in a header. Without it, whoever"
  say "reaches the dashboard's port past the login, such as another container on its"
  say "network, is let in too. setup.sh makes the secret and says where to set it."
  yesno dash_proof "Require the login proxy's secret (X-Dashboard-Proof)?" y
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
ask image "Image: build it from this folder, or the name of a published one (ghcr.io/0x3e4/tempeh:latest)" "build"
if [ "$image" != build ]; then
  case ${image##*/} in *:*) ;; *) image=$image:latest ;; esac # the enforcer's name is made from it
fi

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
  3) say "TLS:           in front; trusted: $(echo "${trusted_ext:+$trusted_ext,}$cdn_trusted" | sed 's/,$//')" ;;
esac
case $cdn_tls in
  http) cdn_how="over HTTP" ;; https) cdn_how="over HTTPS" ;; valid) cdn_how="over HTTPS, certificate checked" ;; *) cdn_how= ;;
esac
[ "$cdn" = none ] || say "CDN:           $cdn, $cdn_how$( [ "$lock" = n ] || echo "; nothing round it (origin_lock)")"
[ "$edge" = n ] || say "Bans at CDN:   $( [ "$edge_mode" = off ] && echo "off; tempeh empties" || echo "a dry run, for") $edge_name's $edge_is $(edge_names "$edge_list" "$edge_account")"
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
say "Dashboard:     $dashboard$( [ "$dashboard" = y ] && echo " ($dash_host)$( [ "$dash_proof" = y ] && echo ", only with the login proxy's secret")")"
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
  replace $cfg '  dir: ""                 # e.g. /etc/letsencrypt' "  dir: $tlsdir"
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
  # The login proxy's secret stays as it is when setup.sh runs again.
  if [ "$dash_proof" = y ]; then
    replace $cfg '  # proxy_proof: {secret_file: /run/secrets/dashboard-proof}' '  proxy_proof: {secret_file: /run/secrets/dashboard-proof}  # setup.sh: config/dashboard-proof'
    [ -s config/dashboard-proof ] || (umask 077; say "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')" > config/dashboard-proof) # a line of its own: the next one goes below it
    chmod 600 config/dashboard-proof 2>/dev/null || true # yours alone until tempeh gets it
  fi
fi
if [ "$geoip" = y ]; then
  replace $cfg '  database: ""' '  database: /data/dbip-country-lite.mmdb'
  replace $cfg '  # asn_database: /data/dbip-asn-lite.mmdb' '  asn_database: /data/dbip-asn-lite.mmdb'
fi
[ "$cdn" != cloudflare ] || replace $cfg '  header: ""' '  header: CF-IPCountry'
[ "$lock" = n ] || replace $cfg '# origin_lock: ["*"]' 'origin_lock: ["*"]       # setup.sh: every host only through the CDN'
# A CDN tempeh knows by name: the proof it sets, from a secret of its own.
# The secret stays as it is when setup.sh runs again: the CDN has it.
if [ "$proof" = y ]; then
  if [ -n "$proof_in" ]; then
    (umask 077; printf '%s' "$proof_in" > config/cdn-proof)
  elif [ ! -s config/cdn-proof ]; then
    (umask 077; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > config/cdn-proof)
  fi
  chmod 600 config/cdn-proof 2>/dev/null || true # yours alone until tempeh gets it
  {
    say ""
    say "# The CDN in front and the proof it sets, written by setup.sh: tempeh takes"
    say "# its word about the visitor only with it (docs/behind-a-cdn.md)."
    say "proxy_proof:"
    say "  $cdn:"
    say "    header: X-Origin-Proof"
    say "    secret_file: /run/secrets/cdn-proof"
    [ "$cdn" != fastly ] || say "    client_header: X-Client-Address # set by Fastly's VCL to client.ip"
    say "    require: true  # a wrong proof never counts; none, once a worker has seen it"
    say "# Its address list, refreshed while tempeh runs (the proof is required)."
    say "proxy_lists: {cache: /data/cdn-ranges.json}"
  } >> $cfg
fi
if [ "$edge" = y ]; then
  # Moved into place: an earlier run gave the file to tempeh.
  [ -z "$edge_token" ] || { (umask 077; printf '%s' "$edge_token" > config/$edge_file.new) && mv -f config/$edge_file.new config/$edge_file; }
  {
    say ""
    if [ "$edge_mode" = off ]; then
      say "# Off, written by setup.sh: tempeh takes its bans off the $edge_is at $edge_name."
      say "# Remove this once tempeh ctl status does not name it any more."
    else
      say "# The bans for $edge_name's $edge_is, written by setup.sh. dry_run writes nothing"
      say "# there; before you set it to on: docs/blocking-at-the-cdn.md."
    fi
    say "edge_push:"
    say "  mode: $edge_mode"
    say "  $edge_cdn:"
    if [ "$edge_at" = cloudfront ]; then
      say "    $edge_key: \"$edge_list\""
      [ -z "$edge_account" ] || say "    $edge_of_key: \"$edge_account\""
    else
      say "    $edge_of_key: \"$edge_account\""
      say "    $edge_key: \"$edge_list\""
    fi
    say "    $edge_file_key: /run/secrets/$edge_file"
  } >> $cfg
fi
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
for t in "$trusted_ext" "$cdn_trusted"; do
  [ -z "$t" ] || trusted=$(echo "${trusted:+$trusted,}$t" | tr -d ' ')
done

# tempeh.yaml is done: where tempeh writes it, hand its folder over. tempeh
# runs as 65532 in the image: it owns the folder, your group may edit the
# file, and the setgid bit keeps that group on the files tempeh writes in
# place of it.
_g=$(id -g)
if [ "$(id -u)" = 0 ]; then _do=
elif ! command -v sudo >/dev/null 2>&1; then _do=none
elif [ -n "$defaults" ]; then _do="sudo -n" # no password prompt to wait on
else _do=sudo; fi
# The proofs' secrets and the token for the CDN's list: tempeh reads them, your group
# too (to give a proof to the CDN and the login proxy), no one else.
hand_over() {
  case $(ls -ln "$1" | awk '{ print $1, $3, $4 }') in
    -r--r-----*" 65532 $_g") return 0 ;; # an earlier run did
  esac
  if [ "$_do" = none ] || ! $_do chown "65532:$_g" "$1" 2>/dev/null || ! $_do chmod 0440 "$1"; then
    say "setup: could not hand $1 to tempeh (uid 65532). Run:"
    say "  sudo chown 65532:$_g $1 && sudo chmod 0440 $1"
    say "tempeh does not start until it can read it."
  fi
}
[ "$proof" = n ] || hand_over config/cdn-proof
[ "$dash_proof" = n ] || hand_over config/dashboard-proof
[ "$edge" = n ] || hand_over config/$edge_file
if [ "$writecfg" = y ]; then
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
      if [ "$caddy_port" = 443 ]; then at_port=; else at_port=":$caddy_port"; fi
      printf '%s {\n' "$(printf '%s' "$hosts" | tr ',' ' ' | sed "s/  */ /g; s/^ //; s/ \$//; s/ /$at_port, /g")$at_port"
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
  [ "$proof" = n ] || say "    - ./config/cdn-proof:/run/secrets/cdn-proof:ro # the CDN's proof; setup.sh made it"
  [ "$dash_proof" = n ] || say "    - ./config/dashboard-proof:/run/secrets/dashboard-proof:ro # the login proxy's secret; setup.sh made it"
  [ "$edge" = n ] || say "    - ./config/$edge_file:/run/secrets/$edge_file:ro # the $edge_token_is for the list of bans (edge_push)"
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
        say "    image: haproxy:3.4.8-alpine"
        say "    volumes: [\"./config/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro\"]"
        ;;
      nginx)
        say "    image: nginx:1.31.11-alpine-slim"
        say "    volumes: [\"./config/nginx.conf:/etc/nginx/nginx.conf:ro\"]"
        ;;
      traefik)
        say "    image: traefik:v3.7.19"
        say "    volumes:"
        say "      - ./config/traefik.yml:/etc/traefik/traefik.yml:ro"
        say "      - ./config/traefik-dynamic.yml:/etc/traefik/dynamic.yml:ro"
        ;;
      caddy)
        say "    image: caddy:2.11.9-alpine"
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
        say "      - \"$bind:$https_port:$caddy_port\""
        say "      - \"$bind:$https_port:$caddy_port/udp\" # HTTP/3"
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
    say "    image: nginx:1.31.11-alpine-slim"
    say "    volumes: [\"./deploy/nginx.conf:/etc/nginx/conf.d/default.conf:ro\"]"
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
  fi
  if [ "$redis" = here ] || [ "$redis" = local ]; then
    say ""
    say "  valkey: # the state the workers share"
    say "    image: valkey/valkey:9.1.4-alpine"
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
    say "    image: prom/prometheus:v3.16.0"
    say "    volumes: [\"./config/prometheus.yml:/etc/prometheus/prometheus.yml:ro\"]"
    say "    ports: [\"127.0.0.1:9090:9090\"]"
    say "    networks: [tempeh]"
    say "    restart: unless-stopped"
    say "    depends_on: [$(echo $names | sed 's/ /, /g')]"
    say ""
    say "  grafana: # http://127.0.0.1:3000, admin / admin: change it at the first login"
    say "    image: grafana/grafana:12.4.15"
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
    say "  docs: # the documentation, built from docs/; see scripts/docs.sh"
    say "    build: {context: ., target: docs}"
    say "    image: tempeh-docs:local"
    say "    networks: [tempeh] # served through tempeh as $docs_host"
    say "    restart: unless-stopped"
  fi
  if [ "$notify" = y ]; then
    say ""
    say "  apprise: # turns tempeh's alerts into messages"
    say "    image: caronc/apprise:2.1.0"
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
  if [ "$dash_proof" = y ]; then
    say "   Have it send X-Dashboard-Proof with the secret in config/dashboard-proof on"
    say "   every request; until then the dashboard answers 403. How, for each proxy:"
    say "   docs/signing-in-and-roles.md, \"The login proxy's secret\"."
    [ "$mode" != 3 ] || say "   If it serves the dashboards of several hosts, give them all this secret: copy"
    [ "$mode" != 3 ] || say "   config/dashboard-proof there before you run setup.sh."
  else
    say "   Whoever else reaches that port gets in without the login: keep other"
    say "   containers off that network, or run setup.sh again and require the secret."
  fi
fi
if [ "$workers" -gt 1 ]; then
  next "Update without downtime: scripts/rollout.sh"
fi
if [ "$redis" = here ]; then
  next "On the other hosts, run ./setup.sh, choose \"Cluster across hosts\" and give them"
  say "   this Redis URL (it is also in .env): redis://:$redis_pass@$redis_bind:6379/0"
fi
[ "$tlsmode" != 1 ] || [ -n "$certs" ] || [ -n "$cdn_tls" ] || next "The certificate is self-signed: browsers warn. Run ./setup.sh again with your certificate folder when you have one."
# The proof: where the CDN sets it. The secret is not printed here, where
# the terminal would keep it: cat config/cdn-proof (your group may read it).
if [ "$proof" = y ]; then
  case $cdn in
    cloudflare)
      next "In Cloudflare: Rules -> Transform Rules -> Modify Request Header, for all"
      say "   incoming requests: set X-Origin-Proof to the secret in config/cdn-proof."
      case $cdn_tls in
        http) say "   SSL/TLS stays Off or Flexible: the secret crosses the internet readable. Full (strict) keeps it private." ;;
        https) say "   SSL/TLS mode Full; Full (strict) with a valid certificate also checks it is this host." ;;
      esac
      ;;
    cloudfront)
      next "In CloudFront: the origin's settings -> Add custom header: X-Origin-Proof,"
      say "   with the secret in config/cdn-proof as its value."
      ;;
    fastly)
      next "In Fastly: a VCL snippet in vcl_recv, with the secret in config/cdn-proof:"
      say "     if (fastly.ff.visits_this_service == 0 && req.restarts == 0) {"
      say "       set req.http.X-Client-Address = client.ip;"
      say "     }"
      say "     set req.http.X-Origin-Proof = \"<the secret>\";"
      ;;
    bunny)
      next "In Bunny: an Edge Rule for all requests with the action Set Request Header:"
      say "   X-Origin-Proof, with the secret in config/cdn-proof as its value."
      ;;
  esac
  [ "$cdn_tls" != http ] || [ "$cdn" = cloudflare ] || say "   $cdn_name reaches tempeh over plain HTTP: the secret crosses the internet readable; HTTPS keeps it private."
  [ "$mode" != 3 ] || [ -n "$proof_in" ] || say "   On the other hosts, setup.sh asks for this secret: paste config/cdn-proof there."
  say "   Until a worker has seen it, tempeh takes $cdn_name's word without it (never with a"
  say "   wrong one); then only with it, on every worker and after restarts too. System ->"
  say "   status (or tempeh ctl status) shows how many came proven."
  [ "$mode" != 3 ] || say "   Check it on every host: one with a secret of its own sees only wrong ones and believes none of $cdn_name's requests."
fi
if [ "$edge" = y ] && [ "$edge_mode" = off ]; then
  next "tempeh takes its bans off $edge_name's $edge_is $(edge_names "$edge_list" "$edge_account"). Until \"tempeh ctl status\""
  say "   does not name it any more, leave edge_push in $cfg and the $edge_token_is."
elif [ "$edge" = y ]; then
  next "See which bans $edge_name's $edge_is would hold: docker compose exec $first tempeh ctl edge-push"
  say "   Leave the dry run for a day. Then set edge_push.mode to on in $cfg,"
  case $edge_cdn in
    cloudflare)
      say "   reload, and make the rule in each domain (Security rules, Custom rules):"
      say "   ip.src in \$tempeh_blocks, with your list's name. docs/blocking-at-the-cdn.md"
      say "   says what to know first: Cloudflare may refuse people a while too long." ;;
    fastly)
      say "   reload, and add a VCL snippet in vcl_recv, with your ACL's name:"
      say "     if (fastly.ff.visits_this_service == 0 && req.restarts == 0 && client.ip ~ tempeh_blocks) {"
      say "       error 403 \"Forbidden\";"
      say "     }"
      say "   docs/blocking-at-the-cdn.md says what to know first." ;;
    aws_waf)
      say "   reload, and add a rule to the web ACL in front of your site for each of the IP"
      say "   sets: originates from an IP address in the set, action Block. With Count first"
      say "   you see whom it would refuse. docs/blocking-at-the-cdn.md says what to know." ;;
  esac
  [ "$edge_had_mode" != on ] || say "   It was on: until you set it so again, tempeh takes its bans off the list."
  [ "$mode" != 3 ] || say "   On the other hosts give setup.sh the same ids and the same $edge_token_is."
elif [ -n "$edge_was" ]; then
  next "tempeh.yaml no longer names the list at $edge_was_name, $(edge_names "$edge_was" "$edge_had_account"): bans still on it stay"
  say "   there, and $edge_was_name goes on refusing these people. Switch off the rule that uses"
  say "   it, or empty it (docs/blocking-at-the-cdn.md, \"Turning it off\")."
fi
[ "$lock" = n ] || next "Requests that go round $cdn_name straight to this host get 403 (origin_lock). Health checks: ask the admin API's /healthz."
