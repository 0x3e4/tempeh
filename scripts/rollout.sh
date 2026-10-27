#!/bin/sh
# Updates the tempeh workers one at a time, so one of them always serves.
#
#   scripts/rollout.sh                      tempeh-a, then tempeh-b
#   scripts/rollout.sh tempeh-1 tempeh-2    other service names
#   scripts/rollout.sh --restart            restart them even without a new
#                                           image (after editing tempeh.yaml)
#
# Pulls (or builds) the new image first, then recreates each worker and
# waits until it is healthy before touching the next. While a worker
# restarts, the load balancer sends its clients to the others. If a worker
# does not come up, the script stops and the rest keep running the old
# version.
set -eu
recreate=
if [ "${1:-}" = "--restart" ]; then
  recreate=--force-recreate
  shift
fi
[ $# -gt 0 ] || set -- tempeh-a tempeh-b
timeout=${ROLLOUT_TIMEOUT:-180}

docker compose pull --ignore-buildable "$@"
docker compose build "$@"

for s in "$@"; do
  echo "rollout: $s"
  docker compose up -d --no-deps $recreate "$s"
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
