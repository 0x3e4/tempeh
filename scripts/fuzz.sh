#!/bin/sh
# Runs every fuzz target (func FuzzXxx in a _test.go file) for FUZZTIME
# each, one after another: go test fuzzes one target per run. A failing
# input is saved under the package's testdata/fuzz/<target>/ and from then
# on runs with every `go test` as a regression test.
#
#   scripts/fuzz.sh                    # every target, 30s each
#   FUZZTIME=10m scripts/fuzz.sh body  # the targets of packages matching "body"
set -eu
cd "$(dirname "$0")/.."
time=${FUZZTIME:-30s}
filter=${1:-}
status=0
for file in $(grep -l '^func Fuzz' $(find internal -name '*_test.go') | sort); do
	pkg=./$(dirname "$file")
	case $pkg in *"$filter"*) ;; *) continue ;; esac
	for target in $(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$file"); do
		echo "== $pkg $target ($time)"
		go test "$pkg" -run '^$' -fuzz "^$target\$" -fuzztime "$time" || status=1
	done
done
exit $status
