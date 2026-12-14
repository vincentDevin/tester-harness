#!/bin/sh
set -eu
set -f
export LC_ALL=C

die() {
	printf '%s\n' "$*" >&2
	exit 1
}

update=${BENCH_UPDATE:-0}
if [ "$#" -gt 0 ]; then
	[ "$#" -eq 1 ] && [ "$1" = "--update" ] || die "Usage: $0 [--update]"
	update=1
fi

go_cmd=${GO:-go}
benchstat=golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce
pkgs=${BENCH_PKGS:-"./internal/grpcwire ./internal/capture/mitm ./internal/governor ./internal/redact ./internal/auditchain ./internal/sandbox"}
env=${BENCH_ENV:-local}
dir=${BENCH_BASELINE_DIR:-.benchmarks}
pattern=${BENCH_PATTERN:-.}
count=${BENCH_COUNT:-10}
benchtime=${BENCH_TIME:-500ms}
threshold=${BENCH_REGRESSION_PCT:-10}
fail=${BENCH_FAIL:-0}

case "$env" in
	[!a-zA-Z0-9]*|*[!a-zA-Z0-9._-]*) die "BENCH_ENV must be an alphanumeric key with optional dots, underscores and hyphens" ;;
esac
case "$update:$fail" in
	[01]:[01]) ;;
	*) die "BENCH_UPDATE and BENCH_FAIL must be 0 or 1" ;;
esac
awk -v threshold="$threshold" 'BEGIN { exit (threshold !~ /^[0-9]+(\.[0-9]+)?$/) }' ||
	die "BENCH_REGRESSION_PCT must be a nonnegative number"

# Split the package list on whitespace and leave Go package patterns to Go.
set -- $pkgs
[ "$#" -gt 0 ] || die "BENCH_PKGS must contain a package"
for pkg do
	case "$pkg" in
		-*) die "BENCH_PKGS must contain only Go package patterns" ;;
	esac
done

cd "$(dirname "$0")/.."
root=$(pwd -P)
case "$dir" in
	/*) ;;
	*) dir=$root/$dir ;;
esac
baseline=$dir/$env.txt
tmp=$(mktemp -d)
pending=
trap 'rm -f "$tmp/current.txt" "$tmp/report.txt"; rmdir "$tmp"; if [ -n "$pending" ]; then rm -f "$pending"; fi' EXIT
trap 'exit 1' HUP INT TERM

"$go_cmd" test -p=1 -run='^$' -bench="$pattern" -benchmem -count="$count" -benchtime="$benchtime" "$@" > "$tmp/current.txt" || {
	status=$?
	cat "$tmp/current.txt" >&2
	exit "$status"
}

if ! grep -Eq '^Benchmark[^[:space:]]+[[:space:]]+[0-9]+[[:space:]]' "$tmp/current.txt"; then
	echo "No benchmarks matched for BENCH_ENV=$env."
	exit 0
fi

if [ "$update" = 1 ]; then
	mkdir -p "$dir"
	dir=$(cd "$dir" && pwd -P)
	baseline=$dir/$env.txt
	case "$dir" in
		"$root"|"$root"/*)
			git check-ignore -q -- "$baseline" ||
				die "Exclude the baseline path in $(git rev-parse --git-path info/exclude) before refreshing it"
			;;
	esac
	[ ! -d "$baseline" ] || die "Baseline path is a directory: $baseline"
	pending=$(mktemp "$dir/.$env.XXXXXX")
	cp "$tmp/current.txt" "$pending"
	mv -f "$pending" "$baseline"
	pending=
	echo "Updated baseline for BENCH_ENV=$env at $baseline."
	exit 0
fi

if [ ! -f "$baseline" ]; then
	cat "$tmp/current.txt"
	echo "No baseline for BENCH_ENV=$env. Run scripts/bench.sh --update to create it."
	exit 0
fi

"$go_cmd" run "$benchstat" "baseline=$baseline" "current=$tmp/current.txt" > "$tmp/report.txt"
cat "$tmp/report.txt"

# Only individual timing rows with a comparison can flag a regression.
regressions=$(awk -v threshold="$threshold" '
	$1 == "pkg:" { pkg = $2 }
	$1 == "│" { timing = ($2 == "sec/op" && /vs base/) }
	timing && match($0, /[[:space:]](~|[-+][0-9]+\.[0-9]+%)[[:space:]]+\(p=/) {
		compared++
		delta = substr($0, RSTART, RLENGTH) + 0
		if (delta > threshold)
			printf "Regression in %s %s: +%.2f%% time/op\n", pkg, $1, delta
	}
	END {
		if (!compared)
			print "No matching timing samples for this baseline." > "/dev/stderr"
	}
' "$tmp/report.txt")
if [ -n "$regressions" ]; then
	printf '%s\n' "$regressions" >&2
	[ "$fail" = 0 ] || exit 1
fi
