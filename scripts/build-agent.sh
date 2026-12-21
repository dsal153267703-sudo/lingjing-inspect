#!/usr/bin/env bash
# Reproducible, zero-CGO endpoint builds and the three ZIPs served by /api/agents/v1/downloads.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
module="$root/apps/agent"
mode="${1:-auto}"
if (( $# > 1 )); then
  echo "usage: build-agent.sh [auto|vendor|-mod=vendor|module|-mod=mod|prepare-vendor]" >&2
  exit 2
fi
case "$mode" in
  auto)
    if [[ -f "$module/vendor/modules.txt" ]]; then mode=vendor; else mode=module; fi
    ;;
  vendor|-mod=vendor) mode=vendor ;;
  module|-mod=mod) mode=module ;;
  prepare-vendor) ;;
  *)
    echo "usage: build-agent.sh [auto|vendor|-mod=vendor|module|-mod=mod|prepare-vendor]" >&2
    exit 2
    ;;
esac

for required in go node sha256sum; do
  command -v "$required" >/dev/null 2>&1 || { echo "missing required tool: $required" >&2; exit 2; }
done
[[ -f "$module/go.mod" ]] || { echo "Go module not found: $module/go.mod" >&2; exit 2; }

# Go and archive scratch state remain on I:, outside the repository lint tree.
native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s\n' "$1"; fi
}
cache="${SENTINEL_BUILD_CACHE:-$(dirname "$root")/_preflight/step6-build-cache}"
if [[ "$cache" =~ ^[A-Za-z]:[\\/] ]] && command -v cygpath >/dev/null 2>&1; then
  cache="$(cygpath -u "$cache")"
fi
mkdir -p "$cache/go/pkg/mod" "$cache/go-build" "$cache/tmp"
export GOPATH="$(native_path "$cache/go")"
export GOMODCACHE="$(native_path "$cache/go/pkg/mod")"
export GOCACHE="$(native_path "$cache/go-build")"
export TMPDIR="$(native_path "$cache/tmp")"
export GOTOOLCHAIN=local CGO_ENABLED=0

if [[ "$mode" == prepare-vendor ]]; then
  ( cd "$module" && go mod vendor )
  mode=vendor
fi
if [[ "$mode" == vendor ]]; then
  [[ -f "$module/vendor/modules.txt" ]] || { echo "offline vendor tree is missing; run build-agent.sh prepare-vendor during the connected build period" >&2; exit 2; }
  export GOPROXY=off GOSUMDB=off
  modflag=-mod=vendor
else
  modflag=-mod=mod
  echo "vendor tree absent or module mode selected; Go may need the configured module proxy" >&2
fi

output="${SENTINEL_AGENT_OUT:-$root/dist/agents}"
if [[ "$output" =~ ^[A-Za-z]:[\\/] ]] && command -v cygpath >/dev/null 2>&1; then
  output="$(cygpath -u "$output")"
fi
mkdir -p "$output"
output="$(cd "$output" && pwd -P)"

for target in windows/amd64 linux/amd64 linux/arm64; do
  os="${target%/*}"
  arch="${target#*/}"
  platform="$os-$arch"
  target_dir="$output/$platform"
  mkdir -p "$target_dir"
  binaries=()
  for binary in sentinel-agent sentinel-guard sentinel-tray sentinel-ctl; do
    suffix=""
    ldflags="-buildid="
    if [[ "$os" == windows ]]; then
      suffix=".exe"
      if [[ "$binary" == sentinel-tray ]]; then
        ldflags="-H=windowsgui -buildid="
      fi
    fi
    artifact="$binary$suffix"
    ( cd "$module"
      GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 go build "$modflag" -buildvcs=false -trimpath -ldflags="$ldflags" \
        -o "$(native_path "$target_dir/$artifact")" "./cmd/$binary"
    )
    binaries+=("$artifact")
  done
  ( cd "$target_dir" && sha256sum --binary "${binaries[@]}" > SHA256SUMS && sha256sum -c SHA256SUMS )

  # ZIP is written with the Node standard library; no archive package or native addon.
  node - "$(native_path "$target_dir")" "$(native_path "$output/$platform.zip")" "${binaries[@]}" <<'NODE'
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";

const [, , source, destination, ...binaries] = process.argv;
if (!source || !destination || binaries.length !== 4) throw new Error("Invalid archive arguments");
const names = [...binaries, "SHA256SUMS"];
const local = [];
const central = [];
let offset = 0;
const crcTable = Array.from({ length: 256 }, (_, value) => {
  let crc = value;
  for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  return crc >>> 0;
});
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
for (const name of names) {
  const filename = Buffer.from(name, "utf8");
  const bytes = readFileSync(join(source, name));
  const compressed = deflateRawSync(bytes, { level: 6 });
  const checksum = crc32(bytes);
  const header = Buffer.alloc(30 + filename.length);
  header.writeUInt32LE(0x04034b50, 0);
  header.writeUInt16LE(20, 4);
  header.writeUInt16LE(8, 8);
  header.writeUInt16LE(0x21, 12);
  header.writeUInt32LE(checksum, 14);
  header.writeUInt32LE(compressed.length, 18);
  header.writeUInt32LE(bytes.length, 22);
  header.writeUInt16LE(filename.length, 26);
  filename.copy(header, 30);
  local.push(header, compressed);

  const record = Buffer.alloc(46 + filename.length);
  record.writeUInt32LE(0x02014b50, 0);
  record.writeUInt16LE(0x0314, 4);
  record.writeUInt16LE(20, 6);
  record.writeUInt16LE(8, 10);
  record.writeUInt16LE(0x21, 14);
  record.writeUInt32LE(checksum, 16);
  record.writeUInt32LE(compressed.length, 20);
  record.writeUInt32LE(bytes.length, 24);
  record.writeUInt16LE(filename.length, 28);
  record.writeUInt32LE(((name === "SHA256SUMS" ? 0o100644 : 0o100755) << 16) >>> 0, 38);
  record.writeUInt32LE(offset, 42);
  filename.copy(record, 46);
  central.push(record);
  offset += header.length + compressed.length;
}
const centralBytes = Buffer.concat(central);
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(names.length, 8);
end.writeUInt16LE(names.length, 10);
end.writeUInt32LE(centralBytes.length, 12);
end.writeUInt32LE(offset, 16);
const temporary = `${destination}.tmp`;
writeFileSync(temporary, Buffer.concat([...local, centralBytes, end]));
renameSync(temporary, destination);
NODE
  printf 'built %s: %s and %s\n' "$target" "$target_dir" "$output/$platform.zip"
done
( cd "$output" && sha256sum --binary windows-amd64.zip linux-amd64.zip linux-arm64.zip > SHA256SUMS && sha256sum -c SHA256SUMS )
echo "agent artifacts complete: $output"
