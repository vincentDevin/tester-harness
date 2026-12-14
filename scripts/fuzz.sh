#!/bin/sh
# Bounded native fuzzing for the parsers that read hostile input. Every listed
# package carries Fuzz targets with in-repo seed corpora; each target runs for
# FUZZ_TIME (default 5s) so the job stays bounded.
set -eu

time=${FUZZ_TIME:-5s}
packages=${FUZZ_PKGS:-"./internal/discovery ./internal/redact ./internal/sandbox ./internal/sigma ./internal/roe ./internal/grpcwire ./internal/auditbundle"}

for pkg in $packages; do
	targets=$(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true)
	if [ -z "$targets" ]; then
		echo "no fuzz targets in $pkg" >&2
		exit 1
	fi
	for target in $targets; do
		echo "fuzz $pkg $target (${time})"
		go test -run='^$' -fuzz="^${target}$" -fuzztime="$time" "$pkg"
	done
done
