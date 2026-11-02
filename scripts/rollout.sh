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
#   scripts/rollout.sh tempeh-1 tempeh-2    other service names
#
# Each worker is brought back and must be healthy before the next one is
# touched. While a worker restarts, the load balancer sends its clients to the
# others. If a worker does not come up, the script stops and the rest keep
# running.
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
[ $# -gt 0 ] || set -- tempeh-a tempeh-b
timeout=${ROLLOUT_TIMEOUT:-180}

if [ "$mode" != restart ]; then
  docker compose pull --ignore-buildable "$@"
  if [ -n "$build" ]; then
    docker compose build "$@"
  fi
fi

for s in "$@"; do
  echo "rollout: $s"
  case $mode in
    restart) docker compose restart "$s" ;;
    recreate) docker compose up -d --no-deps --force-recreate "$s" ;;
    *) docker compose up -d --no-deps "$s" ;; # a no-op if the image is the same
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
