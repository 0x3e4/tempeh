#!/bin/sh
# Updates the tempeh workers one at a time, so one of them always serves.
#
#   scripts/rollout.sh                      pull the image; recreate a worker
#                                           only if its image changed
#   scripts/rollout.sh --restart            restart them in place, no pull
#                                           (after editing tempeh.yaml)
#   scripts/rollout.sh --recreate           recreate them even without a new
#                                           image (after editing compose.yml
#                                           or .env)
#   scripts/rollout.sh --build              build the image from this
#                                           checkout first (build: in compose)
#   scripts/rollout.sh tempeh-a tempeh-c    only these workers (default: every
#                                           service named tempeh or tempeh-*)
#
# Each worker is brought back and must be healthy before the next one is
# touched. While a worker restarts, the load balancer sends its clients to the
# others. If a worker does not come up, the script stops and the rest keep
# running.
#
# A worker that stops drains first (listen.drain, 5s): it answers what still
# comes and closes each connection after the answer. Once one is back, the
# script waits ROLLOUT_SETTLE seconds (10) before the next: the load balancer
# has to learn its new address (deploy/lb.conf resolves every 5s) and forget
# that it failed, or it would find no worker while the next one stops.
set -eu
mode=update
build=
while [ $# -gt 0 ]; do
  case $1 in
    --restart) mode=restart ;;
    --recreate) mode=recreate ;;
    --build) build=yes ;;
    --) shift; break ;;
    -*) echo "rollout: unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
  shift
done
if [ $# -eq 0 ]; then
  # The workers compose.yml (setup.sh) has: tempeh, or tempeh-a, tempeh-b, ...
  set -- $(docker compose config --services | grep -E '^tempeh(-[a-z0-9]+)?$' | sort)
  [ $# -gt 0 ] || { echo "rollout: no tempeh service in compose.yml" >&2; exit 1; }
fi
timeout=${ROLLOUT_TIMEOUT:-180}
settle=${ROLLOUT_SETTLE:-10}

if [ "$mode" != restart ]; then
  docker compose pull --ignore-buildable --ignore-pull-failures "$@" # an image built here is not in a registry
  if [ -n "$build" ]; then
    docker compose build "$@"
  fi
fi

first=yes
for s in "$@"; do
  if [ -z "$first" ] && [ "$settle" -gt 0 ]; then
    echo "rollout: waiting ${settle}s for the load balancer to take the last one back"
    sleep "$settle"
  fi
  first=
  echo "rollout: $s"
  case $mode in
    restart) docker compose restart "$s" ;;
    recreate) docker compose up -d --no-deps --force-recreate "$s" ;;
    *)
      # A no-op if the image is the same: then there is nothing to settle.
      before=$(docker compose ps -q "$s")
      docker compose up -d --no-deps "$s"
      [ "$(docker compose ps -q "$s")" = "$before" ] && first=yes
      ;;
  esac
  id=$(docker compose ps -q "$s")
  waited=0
  while :; do
    health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id")
    case $health in
      healthy|none) break ;;
    esac
    if [ "$waited" -ge "$timeout" ]; then
      echo "rollout: $s is $health after ${timeout}s; stopping, the other workers keep serving" >&2
      docker compose logs --tail 30 "$s" >&2
      exit 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  echo "rollout: $s is up"
done
