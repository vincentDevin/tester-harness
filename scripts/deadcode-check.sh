#!/bin/sh
# Fails on unreachable code: any function the tests never reach, and any
# function the binaries never reach that is not listed in .deadcode-allow.
# Allow-list entries that have become reachable fail too, so the list stays
# current. `deadcode -whylive=<pkg>.<func> ./cmd/...` explains why a function
# is still reachable.
set -eu

GO=${GO:-go}
DEADCODE=${DEADCODE:-golang.org/x/tools/cmd/deadcode@v0.53.0}
ALLOW=${DEADCODE_ALLOW:-.deadcode-allow}
OUT=${DEADCODE_OUT:-$(mktemp -d)}
FORMAT='{{range .Funcs}}{{$.Path}}.{{.Name}}{{"\n"}}{{end}}'

"$GO" run "$DEADCODE" -test -f "$FORMAT" ./... > "$OUT/deadcode-tests.txt"
"$GO" run "$DEADCODE" -f "$FORMAT" ./cmd/... > "$OUT/deadcode-binaries.txt"
sort -o "$OUT/deadcode-tests.txt" "$OUT/deadcode-tests.txt"
sort -o "$OUT/deadcode-binaries.txt" "$OUT/deadcode-binaries.txt"
grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$ALLOW" | awk '{print $1}' | sort -u > "$OUT/deadcode-allowed.txt"

fail=0
if [ -s "$OUT/deadcode-tests.txt" ]; then
	echo "Unreachable even from tests; delete it:"
	sed 's/^/  /' "$OUT/deadcode-tests.txt"
	fail=1
fi
unlisted=$(comm -23 "$OUT/deadcode-binaries.txt" "$OUT/deadcode-allowed.txt")
if [ -n "$unlisted" ]; then
	echo "Unreachable from the binaries and not in $ALLOW; delete it, wire it, or list it with a reason:"
	echo "$unlisted" | sed 's/^/  /'
	fail=1
fi
stale=$(comm -13 "$OUT/deadcode-binaries.txt" "$OUT/deadcode-allowed.txt")
if [ -n "$stale" ]; then
	echo "Listed in $ALLOW but reachable now; remove the line:"
	echo "$stale" | sed 's/^/  /'
	fail=1
fi
if [ "$fail" -eq 0 ]; then
	echo "deadcode: ok ($(wc -l < "$OUT/deadcode-binaries.txt" | tr -d ' ') allow-listed)"
fi
exit "$fail"
