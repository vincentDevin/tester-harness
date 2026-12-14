#!/bin/sh
# Reports own-package statement coverage from a Go cover profile, excluding
# cmd/ (main wiring) and internal/testkit/ (test support): a per-package table,
# lowest first, then the total. With COVERAGE_FLOOR set, fails when the total
# is below it; with PACKAGE_FLOOR set, fails when any package is below it,
# naming each one. Usage: coverage.sh [profile] [filtered-profile]
set -eu

GO=${GO:-go}
IN=${1:-coverage.out}
OUT=${2:-coverage.filtered.out}
MODULE=$("$GO" list -m)

grep -v -e "^$MODULE/cmd/" -e "^$MODULE/internal/testkit/" "$IN" > "$OUT"

# One "<covered> <statements> <package>" line per package.
packages=$(awk -v mod="$MODULE/" '
	NR > 1 {
		split($1, loc, ":"); pkg = loc[1]; sub(/\/[^\/]*$/, "", pkg); sub("^" mod, "", pkg)
		n = $(NF - 1); stmts[pkg] += n; if ($NF > 0) hit[pkg] += n
	}
	END { for (p in stmts) print hit[p] + 0, stmts[p], p }
' "$OUT")

echo "Coverage by package (statements; cmd/ and internal/testkit/ excluded):"
echo "$packages" | awk '{ printf "%6.1f%%  %6d  %s\n", 100 * $1 / $2, $2, $3 }' | sort -n

summary=$("$GO" tool cover -func="$OUT" | tail -1)
echo "$summary"
total=$(echo "$summary" | awk '{ gsub(/%/, "", $NF); print $NF }')

fail=0
if [ -n "${COVERAGE_FLOOR:-}" ]; then
	echo "Coverage floor check: ${total}% vs floor ${COVERAGE_FLOOR}%"
	awk -v t="$total" -v f="$COVERAGE_FLOOR" 'BEGIN {
		if (t + 0 < f + 0) { printf "FAIL: total coverage %s%% is below the floor of %s%%\n", t, f; exit 1 }
	}' || fail=1
fi
if [ -n "${PACKAGE_FLOOR:-}" ]; then
	echo "Package floor check: every package at least ${PACKAGE_FLOOR}%"
	under=$(echo "$packages" | awk -v f="$PACKAGE_FLOOR" '
		100 * $1 / $2 < f + 0 {
			short = f * $2 / 100 - $1
			if (short > int(short)) short = int(short) + 1
			printf "FAIL: %s is at %.2f%%, below the package floor of %s%% (%d statements short)\n", $3, 100 * $1 / $2, f, short
		}' | sort)
	if [ -n "$under" ]; then
		echo "$under"
		fail=1
	fi
fi
exit "$fail"
