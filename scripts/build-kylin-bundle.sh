#!/usr/bin/env bash
# Offline packaging host entry. Python standard library handles portable ZIP/tar metadata.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
if command -v cygpath >/dev/null 2>&1; then
  root="$(cygpath -w "$root")"
fi
exec python3 "$root/scripts/build_kylin_bundle.py" "$root" "$@"
