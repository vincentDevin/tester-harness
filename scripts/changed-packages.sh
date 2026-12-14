#!/usr/bin/env bash
# changed-packages.sh — the package set a merge-request pipeline verifies.
#
# The builder's local loop (`.opencode/workflow.md`) tests only the packages it
# touched against a live Postgres, and the full suite runs on the nightly/tag
# pipeline. This script is the same scope for CI: the packages whose files
# changed since the merge request's base, plus (with --rdeps) every package that
# imports one of them. A module or dependency-file change falls back to ./...
#
# Usage: scripts/changed-packages.sh [--rdeps] [--base REF]
# Prints a space-separated package list (./pkg/...), or ./... for a full run.
# Prints nothing when no Go package changed; the caller then skips the test.
set -euo pipefail

rdeps= base=
while (($#)); do
  case $1 in
    --rdeps) rdeps=1 ;;
    --base) base=$2; shift ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "changed-packages: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

# The merge request's diff base, then the merge-base with main, then HEAD~1.
if [[ -z $base ]]; then
  if [[ -n ${CI_MERGE_REQUEST_TARGET_BRANCH_SHA:-} ]]; then
    base=$CI_MERGE_REQUEST_TARGET_BRANCH_SHA
  elif git rev-parse --verify -q origin/main >/dev/null; then
    base=$(git merge-base origin/main HEAD 2>/dev/null || echo origin/main)
  else
    base=HEAD~1
  fi
fi

files=$(git diff --name-only "$base" HEAD 2>/dev/null || true)
if [[ -z $files ]]; then
  exit 0
fi

# A dependency or module change can affect every package.
if grep -Eq '^(go\.mod|go\.sum)$' <<<"$files"; then
  echo "./..."
  exit 0
fi

changed=$(mktemp)
trap 'rm -f "$changed"' EXIT
for f in $files; do
  dir=$(dirname "$f")
  while [[ $dir != . ]] && ! compgen -G "$dir/*.go" >/dev/null; do
    dir=$(dirname "$dir")
  done
  [[ $dir == . ]] && continue
  echo "./$dir" >>"$changed"
done
sort -u -o "$changed" "$changed"

if [[ ! -s $changed ]]; then
  exit 0
fi

if [[ -z $rdeps ]]; then
  tr '\n' ' ' <"$changed" | sed 's/ $//'
  echo
  exit 0
fi

# Include the importers of every changed package (production and test imports),
# so a shared-package change verifies its consumers too.
mod=$(go list -m)
want=$(mktemp)
all=$(mktemp)
trap 'rm -f "$changed" "$want" "$all"' EXIT
sed "s#^\./#$mod/#" "$changed" >"$want"
go list -f '{{.ImportPath}} {{join .Deps " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./... >"$all"

{
  cat "$changed"
  awk -v mod="$mod/" '
    NR == FNR { wanted[$1] = 1; next }
    {
      hit = 0
      for (i = 2; i <= NF; i++) if ($i in wanted) { hit = 1; break }
      if (hit) { p = $1; sub("^" mod, "", p); print "./" p }
    }
  ' "$want" "$all"
} | sort -u | tr '\n' ' ' | sed 's/ $//'
echo
