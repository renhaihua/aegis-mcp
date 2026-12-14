#!/usr/bin/env bash
# Enforce the coverage floors defined in
# docs/plans/PRODUCTION_READINESS_FIX_PLAN.md §4.3.
#
# Usage:
#   go test -coverprofile=coverage.out ./...
#   ./scripts/check_coverage.sh coverage.out
#
# The profile is produced by `go test -coverprofile`, whose per-package
# coverage is already encoded in the file; we re-measure each gated package
# with `go tool cover -func` so the check works for both merged and
# per-package profiles.

set -euo pipefail

PROFILE="${1:-coverage.out}"

if [[ ! -f "$PROFILE" ]]; then
  echo "coverage profile not found: $PROFILE" >&2
  echo "run: go test -coverprofile=$PROFILE ./..." >&2
  exit 1
fi

# package path -> minimum coverage percentage
declare -a PACKAGES=(
  "aegis-mcp/internal/server/api/middleware:85"
  "aegis-mcp/internal/server:80"
  "aegis-mcp/internal/agent/handler:75"
  "aegis-mcp/internal/gateway:85"
  "aegis-mcp/internal/server/api:60"
  "aegis-mcp/internal/server/service:65"
)

fail=0

for entry in "${PACKAGES[@]}"; do
  pkg="${entry%:*}"
  floor="${entry##*:}"

  # `go tool cover -func` prints one line per function plus a "total:" line.
  # Restrict to the target package by re-running coverage for that package so
  # the total line reflects only that package.
  tmp="$(mktemp)"
  if ! go test -coverprofile="$tmp" "$pkg" >/dev/null 2>&1; then
    echo "FAIL  $pkg (tests failed while measuring coverage)"
    fail=1
    rm -f "$tmp"
    continue
  fi

  total="$(go tool cover -func="$tmp" | awk '/^total:/ {gsub(/%/,"",$3); print $3}')"
  rm -f "$tmp"

  if [[ -z "$total" ]]; then
    echo "FAIL  $pkg (could not determine coverage)"
    fail=1
    continue
  fi

  # Integer comparison of one-decimal percentages without bc.
  total_int="${total%%.*}"
  if (( total_int < floor )); then
    echo "FAIL  $pkg  ${total}% < ${floor}%"
    fail=1
  else
    echo "OK    $pkg  ${total}% >= ${floor}%"
  fi
done

if (( fail != 0 )); then
  echo
  echo "coverage gate failed; see docs/plans/PRODUCTION_READINESS_FIX_PLAN.md §4.3" >&2
  exit 1
fi

echo
echo "all coverage gates passed"
