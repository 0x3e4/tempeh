#!/bin/sh
# Publishes the policy files as rules/release.json, and the community's
# packs (rules/community/) as rules/community.json: the signed files every
# tempeh with `rule_sources: {sources: [{preset: tempeh}, {preset:
# community}]}` reads from this repository's main branch. Run it when either
# changed, and commit what it wrote with the change:
#
#   scripts/sign-rules.sh ~/.tempeh/rules-signing.key
#
# The key is the private half of tempehKey (internal/rulesource/key.go). It
# belongs in no repository and on no server. A signature is your word for
# every rule in the file: read what a pull request changed before.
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

# With the key's path as $1, and the known files as $2.
steps='set -e
go run ./cmd/tempeh rules check -own policies rules/community
go run ./cmd/tempeh rules sign -name tempeh -known "$2" -o rules/release.json -key "$1" policies
go run ./cmd/tempeh rules sign -name community -o rules/community.json -key "$1" rules/community'
if command -v go >/dev/null 2>&1; then
	exec sh -c "$steps" sh "$key" "$known"
fi
# No Go here: the image the Dockerfile builds with has it.
image=$(sed -n 's/^FROM .*\(golang:[^ ]*\).*/\1/p' Dockerfile | head -n 1)
dir=$(cd "$(dirname "$key")" && { pwd -W 2>/dev/null || pwd; })
src=$(pwd -W 2>/dev/null || pwd)
MSYS_NO_PATHCONV=1 exec docker run --rm -v "$src:/src" -v "$dir/$(basename "$key"):/key:ro" \
	-v tempeh-gomod:/go/pkg/mod -v tempeh-gocache:/root/.cache/go-build \
	-w /src -e GOFLAGS=-buildvcs=false "$image" sh -c "$steps" sh /key "$known"
