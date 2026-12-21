#!/usr/bin/env bash
# Install a verified, self-contained manager tree; no target-side npm, Go or network access.
set -euo pipefail
umask 077
export LC_ALL=C

bundle="$(cd "$(dirname "$0")/../.." && pwd -P)"
install_dir="/opt/sentinel-inspect"
data_dir="/var/lib/sentinel-inspect"
service="sentinel-inspect"
check_only=0
cert_host="$(hostname -f 2>/dev/null || hostname)"
cert_ips=""

usage() {
  cat <<'USAGE'
Usage: deploy/kylin/install.sh [--check --offline] [--cert-host DNS_NAME] [--cert-ip IPv4]
--check --offline validates the extracted archive and runs the bundled Node
SQLite/TLS self-check without installing a service. The normal install requires
root, preserves an existing data directory, and refuses to replace /opt files.
USAGE
}
die() { printf 'LingJing Inspect install: %s\n' "$*" >&2; exit 1; }
while (( $# )); do
  case "$1" in
    --check) check_only=1; shift ;;
    --offline) shift ;;
    --cert-host|--cert-ip)
      (( $# >= 2 )) || { usage >&2; exit 2; }
      if [[ "$1" == --cert-host ]]; then cert_host="$2"; else
        [[ "$2" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "invalid IPv4: $2"
        IFS=. read -r a b c d <<< "$2"
        for octet in "$a" "$b" "$c" "$d"; do (( 10#$octet <= 255 )) || die "invalid IPv4: $2"; done
        if [[ -n "$cert_ips" ]]; then cert_ips+=","; fi
        cert_ips+="$2"
      fi
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[[ "$cert_host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "invalid certificate DNS name"
for required in \
  runtime/node/bin/node app/apps/server/dist/index.js app/apps/webui/dist/index.html \
  app/apps/webui/dist/fill.html app/node_modules offline-assets/rules-bundle.zip \
  agent-downloads/linux-amd64.zip agent-downloads/linux-arm64.zip agent-downloads/windows-amd64.zip \
  deploy/kylin/sentinel-inspect.service run.sh FILES MANIFEST-SHA256; do
  [[ -e "$bundle/$required" ]] || die "incomplete bundle: $required"
done
for root_file in run.sh FILES MANIFEST-SHA256; do
  [[ -f "$bundle/$root_file" && ! -L "$bundle/$root_file" ]] ||
    die "bundle root entry is not a regular file: $root_file"
done
for tool in sha256sum find sort diff mktemp rm; do
  command -v "$tool" >/dev/null 2>&1 || die "missing verification tool: $tool"
done
if find "$bundle/runtime" "$bundle/app" "$bundle/agent-downloads" "$bundle/offline-assets" "$bundle/deploy" -type l -print -quit | grep -q .; then
  die "symbolic links are not allowed in the delivery archive"
fi
(cd "$bundle" && sha256sum --strict -c MANIFEST-SHA256 >/dev/null) || die "bundle SHA-256 manifest failed"
diff -u "$bundle/FILES" <(
  (cd "$bundle" && find ./runtime ./app ./agent-downloads ./offline-assets ./deploy -type f -print && printf './run.sh\n') | sort
) >/dev/null || die "bundle file inventory differs"
printf 'Offline bundle SHA-256 and file inventory: OK\n'

if (( check_only )); then
  check_data="$(mktemp -d -t sentinel-inspect-check.XXXXXXXX)" || die "cannot create temporary self-check data directory"
  trap 'rm -rf -- "$check_data"' EXIT
  export SENTINEL_DATA_DIR="$check_data"
  "$bundle/run.sh" --check --offline
  exit $?
fi

[[ "$EUID" -eq 0 ]] || die "installation requires root"
for tool in systemctl getent groupadd useradd runuser install cp; do
  command -v "$tool" >/dev/null 2>&1 || die "missing local installation tool: $tool"
done
[[ ! -e "$install_dir" && ! -L "$install_dir" ]] || die "$install_dir already exists; refuse to overwrite"
[[ ! -L "$data_dir" ]] || die "data directory is a symbolic link"
[[ ! -e "/etc/systemd/system/$service.service" && ! -L "/etc/systemd/system/$service.service" ]] ||
  die "service unit already exists; refuse to overwrite"
if ! getent group "$service" >/dev/null 2>&1; then groupadd --system "$service"; fi
if ! id "$service" >/dev/null 2>&1; then
  useradd --system --gid "$service" --home "$data_dir" --shell /usr/sbin/nologin "$service"
fi
install -d -o root -g root -m 0755 "$install_dir"
for tree in runtime app agent-downloads offline-assets deploy; do cp -a "$bundle/$tree" "$install_dir/$tree"; done
install -o root -g root -m 0755 "$bundle/run.sh" "$install_dir/run.sh"
install -o root -g root -m 0644 "$bundle/FILES" "$install_dir/FILES"
install -o root -g root -m 0644 "$bundle/MANIFEST-SHA256" "$install_dir/MANIFEST-SHA256"
chown -R root:root "$install_dir"
chmod -R go-w "$install_dir"
install -d -o "$service" -g "$service" -m 0700 "$data_dir"
check_json="$(runuser -u "$service" -- env \
  SENTINEL_OFFLINE=1 \
  SENTINEL_DATA_DIR="$data_dir" \
  SENTINEL_TLS_DNS="$cert_host" \
  SENTINEL_TLS_IP="$cert_ips" \
  "$install_dir/run.sh" --check --offline)" || die "bundled manager self-check failed"
printf '%s\n' "$check_json"
[[ -s "$data_dir/tls/server.crt" && -s "$data_dir/tls/server.key" ]] || die "TLS material was not generated"
[[ "$check_json" == *'"certPin":"'* ]] || die "TLS certPin was not reported"
install -o root -g root -m 0644 "$install_dir/deploy/kylin/$service.service" "/etc/systemd/system/$service.service"
systemctl daemon-reload
systemctl enable --now "$service.service"
printf 'Installed: %s; service: %s\n' "$install_dir" "$(systemctl is-active "$service.service")"
printf 'Distribute this exact manager certificate to enrolled endpoint trust stores: %s\n' "$data_dir/tls/server.crt"
printf 'Agent WSS endpoint: wss://%s:8443/ws/agent\n' "$cert_host"
printf 'Firewall ACL: allow TCP 7777 for administrators/owners and TCP 8443 for enrolled endpoints.\n'
