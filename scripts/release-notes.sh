#!/bin/sh
# Prints what CHANGELOG.md says about a release, for its page on GitHub.
# Links into the repository get their full address, at that release: on the
# page they would lead nowhere.
#
#   scripts/release-notes.sh v0.54.0
#
# Stops if the changelog has no such release, or nothing about it.
set -eu
cd "$(dirname "$0")/.."
tag=${1:?usage: scripts/release-notes.sh TAG}
blob=https://github.com/${GITHUB_REPOSITORY:-0x3e4/tempeh}/blob/$tag/

# From the release's heading to the next one, or to the links at the end.
notes=$(awk -v heading="## [${tag#v}]" '
  /^## / { on = index($0, heading) == 1; next }
  /^\[[^]]+\]: / { on = 0 }
  on && (NF || seen) { seen = 1; print }
' CHANGELOG.md)
[ -n "$notes" ] || { echo "CHANGELOG.md says nothing about ${tag#v}" >&2; exit 1; }

# Full addresses and anchors stay as they are.
printf '%s\n' "$notes" | sed -E "s~\]\(([a-z]+:|#)~]@@(\1~g; s~\]\(~](${blob}~g; s~\]@@\(~](~g"
