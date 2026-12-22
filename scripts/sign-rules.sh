#!/bin/sh
# Publishes the policy files as rules/release.json, the signed file every
# tempeh with `rule_sources: {sources: [{preset: tempeh}]}` reads from this
# repository's main branch. Run it when policies/ changed, and commit the
# file with the change:
#
#   scripts/sign-rules.sh ~/.tempeh/rules-signing.key
#
# The key is the private half of tempehKey (internal/rulesource/key.go). It
# belongs in no repository and on no server.
set -eu
cd "$(dirname "$0")/.."
key=${1:?usage: scripts/sign-rules.sh KEYFILE}
[ -f "$key" ] || { echo "no such key: $key" >&2; exit 1; }

# Every version there ever was: a gateway replaces a copy from an older
# image, and leaves alone a file someone edited.
mkdir -p build
known=build/rules-known.txt
: >"$known"
git log --format=%H -- policies | while read -r commit; do
	git ls-tree --name-only "$commit" policies/ | grep '\.yaml$' | while read -r file; do
		printf '%s  %s\n' "$(git show "$commit:$file" | sha256sum | cut -d' ' -f1)" "$(basename "$file")"
	done
done | sort -u >"$known"

sign="go run ./cmd/tempeh rules sign -name tempeh -known $known -o rules/release.json"
if command -v go >/dev/null 2>&1; then
	exec $sign -key "$key" policies
fi
# No Go here: the image the Dockerfile builds with has it.
image=$(sed -n 's/^FROM .*\(golang:[^ ]*\).*/\1/p' Dockerfile | head -n 1)
dir=$(cd "$(dirname "$key")" && { pwd -W 2>/dev/null || pwd; })
src=$(pwd -W 2>/dev/null || pwd)
MSYS_NO_PATHCONV=1 exec docker run --rm -v "$src:/src" -v "$dir/$(basename "$key"):/key:ro" \
	-v tempeh-gomod:/go/pkg/mod -v tempeh-gocache:/root/.cache/go-build \
	-w /src -e GOFLAGS=-buildvcs=false "$image" $sign -key /key policies
