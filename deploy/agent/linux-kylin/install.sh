#!/usr/bin/env bash
set -euo pipefail
umask 077

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
source_dir="$script_dir/bin"
enrollment_file=""
guard_secret_file=""
ca_file=""
use_system_ca=0
check_only=0
immutable=0
defer_start=0
start_installed=0
source_specified=0
approve_kysec_network=0

usage() {
  cat >&2 <<'USAGE'
usage: install.sh [--source BIN_DIR] [--enroll-file ROOT_ONLY_JSON]
                  [--guard-secret-file ROOT_ONLY_BASE64_32B]
                  (--ca-file MANAGER_CERT_OR_PRIVATE_CA_PEM | --use-system-ca)
                  [--immutable] [--check] [--defer-start]
       install.sh --start-installed [--enroll-file ROOT_ONLY_JSON] [--immutable]
                  [--approve-kysec-network]

The bundle's bin/ must contain four Linux binaries and SHA256SUMS. On first
installation, --enroll-file is required. Its JSON must contain managerUrl,
agentId, token, certPin, deviceSecret, bootId, version, guardIpc, auditPath,
controlIpc and the intended desktopUid. It is consumed only through stdin to
create an encrypted config and a separate private key; the plaintext is not
copied into /opt or /var/lib.

Guard's separately registered 32-byte key is supplied as standard Base64 in
--guard-secret-file. It is copied only to /var/lib/sentinel-guard/guard.secret
(root:root 0600). A separate root-only guard-manifest.json pins the Agent ID,
manager URL and certPin from the protected enrollment file. On an upgrade
without that manifest, --enroll-file is mandatory; never trust Agent-owned
encrypted config to bootstrap Guard identity. Both input files need canonical
absolute paths beneath root-owned, non-writable directory ancestors.
The Agent's encrypted config and WAL remain in /var/lib/sentinel-agent under
a dedicated non-login, non-root service UID. Existing installations require
the original protected enrollment JSON or `--inspect-install-paths` support
to migrate the exact configured Agent WAL path without data loss.

On a host with KYSEC execution control, --defer-start installs the verified
files and units but leaves the supervisor disabled and stopped. The local
security administrator must approve the four installed binaries individually
against /opt/sentinel-agent/SHA256SUMS, then run --start-installed. That
second step rechecks installed hashes before enrolling (if needed), starting
and enabling the supervised service. Never disable KYSEC for this workflow.
If KYSEC application network control is active, --start-installed also needs
--approve-kysec-network: after the hash and execution-label checks, it grants
network access only to the installed sentinel-agent and sentinel-guard files.
The administrator must independently verify the live WSS connection.
USAGE
}

die() { printf 'sentinel install: %s\n' "$*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    --source|--enroll-file|--ca-file|--guard-secret-file)
      (( $# >= 2 )) || { usage; exit 2; }
      case "$1" in
        --source) source_dir="$2"; source_specified=1 ;;
        --enroll-file) enrollment_file="$2" ;;
        --guard-secret-file) guard_secret_file="$2" ;;
        --ca-file) ca_file="$2" ;;
      esac
      shift 2
      ;;
    --use-system-ca) use_system_ca=1; shift ;;
    --immutable) immutable=1; shift ;;
    --check) check_only=1; shift ;;
    --defer-start) defer_start=1; shift ;;
    --start-installed) start_installed=1; shift ;;
    --approve-kysec-network) approve_kysec_network=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done
if (( check_only + defer_start + start_installed > 1 )); then die 'choose only one of --check, --defer-start or --start-installed'; fi
if (( defer_start && immutable )); then die '--immutable is only available after KYSEC approval; use --start-installed --immutable'; fi
if (( approve_kysec_network && ! start_installed )); then die '--approve-kysec-network is only valid with --start-installed'; fi
if (( start_installed )); then
  (( ! source_specified )) || die '--start-installed checks only /opt/sentinel-agent; do not pass --source'
  [[ -z "$ca_file" && "$use_system_ca" -eq 0 ]] || die 'certificate trust must be configured during --defer-start, not --start-installed'
  source_dir=/opt/sentinel-agent
fi
if [[ -n "$ca_file" && "$use_system_ca" -eq 1 ]]; then die 'choose --ca-file or --use-system-ca, not both'; fi
if [[ -z "$ca_file" && "$use_system_ca" -eq 0 && "$check_only" -eq 0 && "$start_installed" -eq 0 ]]; then die 'choose --ca-file for self-signed TLS or --use-system-ca for an already trusted private CA'; fi
if [[ -n "$ca_file" ]]; then
  [[ -f "$ca_file" && ! -L "$ca_file" ]] || die "CA PEM is missing or a symlink: $ca_file"
  command -v openssl >/dev/null 2>&1 || die 'openssl is required to validate the supplied manager certificate'
  openssl x509 -in "$ca_file" -noout >/dev/null 2>&1 || die 'invalid manager CA PEM'
  openssl x509 -in "$ca_file" -checkend 0 -noout >/dev/null 2>&1 || die 'manager CA PEM is expired'
fi

for command in sha256sum install stat cat chmod sleep sed readlink dirname mktemp mv rm; do
  command -v "$command" >/dev/null 2>&1 || die "missing required command: $command"
done
[[ -d "$source_dir" && ! -L "$source_dir" ]] || die "binary source directory is missing or a symlink: $source_dir"
source_dir="$(cd "$source_dir" && pwd -P)"
[[ -f "$source_dir/SHA256SUMS" && ! -L "$source_dir/SHA256SUMS" ]] || die 'SHA256SUMS is missing or a symlink'

binaries=(sentinel-agent sentinel-guard sentinel-tray sentinel-ctl)
clean_sums="$(tr -d '\r' < "$source_dir/SHA256SUMS" | sed '/^[[:space:]]*$/d')"
[[ "$(printf '%s\n' "$clean_sums" | wc -l)" -eq 4 ]] || die 'SHA256SUMS must contain exactly four entries'
for binary in "${binaries[@]}"; do
  [[ -f "$source_dir/$binary" && ! -L "$source_dir/$binary" ]] || die "missing regular binary: $binary"
  [[ "$(printf '%s\n' "$clean_sums" | grep -Ec "^[0-9a-fA-F]{64} [ *]${binary}$")" -eq 1 ]] || die "SHA256SUMS has no unique entry for $binary"
done
(cd "$source_dir" && printf '%s\n' "$clean_sums" | sha256sum --strict -c -) || die 'binary integrity check failed'
if (( check_only )); then
  printf 'Linux agent package verified: %s\n' "$source_dir"
  exit 0
fi

[[ "$EUID" -eq 0 ]] || die 'installation requires root'
command -v systemctl >/dev/null 2>&1 || die 'systemd/systemctl is required'
if systemctl is-active --quiet sentinel-guard.service; then
  die 'guard is active; complete the authorized 8-digit exit before upgrading'
fi
for process_exe in /proc/[0-9]*/exe; do
  process_target="$(readlink "$process_exe" 2>/dev/null || true)"
  if [[ "$process_target" == /opt/sentinel-agent/sentinel-agent ||
        "$process_target" == /opt/sentinel-agent/sentinel-guard ]]; then
    die "Sentinel process is still running outside an active Guard service: $process_exe"
  fi
done
for command in getent groupadd useradd usermod id python3 cmp; do
  command -v "$command" >/dev/null 2>&1 || die "missing required command: $command"
done

agent_user=sentinel-inspect-agent
control_group=sentinel-inspect-control
if ! getent group "$control_group" >/dev/null; then
  groupadd --system "$control_group"
fi
if ! getent passwd "$agent_user" >/dev/null; then
  nologin_shell=/usr/sbin/nologin
  [[ -x "$nologin_shell" ]] || nologin_shell=/sbin/nologin
  [[ -x "$nologin_shell" ]] || die 'nologin shell is unavailable'
  useradd --system --no-create-home --home-dir /nonexistent --shell "$nologin_shell" --gid "$control_group" "$agent_user"
fi
agent_uid="$(id -u "$agent_user")"
agent_gid="$(id -g "$agent_user")"
[[ "$agent_uid" =~ ^[1-9][0-9]*$ && "$agent_gid" =~ ^[1-9][0-9]*$ ]] || die 'dedicated Agent UID/GID must be non-root'
[[ "$(getent group "$control_group" | cut -d: -f3)" == "$agent_gid" ]] || die 'Agent primary group must be the dedicated control group'
[[ "$(id -G "$agent_user")" == "$agent_gid" ]] || die 'Agent must not inherit supplementary groups'
agent_shell="$(getent passwd "$agent_user" | cut -d: -f7)"
[[ "$agent_shell" == /usr/sbin/nologin || "$agent_shell" == /sbin/nologin ]] || die 'Agent account must have a non-login shell'

# KYSEC execution approval and application network approval are independent.
# In particular, a verified executable can still be denied by KYSEC_NETCTL.
# Do not silently start an offline Guard or turn off host-wide protection.
kysec_enabled=0
kysec_network_active=0
if command -v getstatus >/dev/null 2>&1; then
  kysec_status="$(getstatus)" || die 'could not read KYSEC status'
  if grep -Eiq '^[[:space:]]*kysec[[:space:]]+status:[[:space:]]*enabled([[:space:]]|$)' <<< "$kysec_status"; then
    kysec_enabled=1
    if grep -Eiq '^[[:space:]]*net[[:space:]]+control[[:space:]]*:[[:space:]]*(warning|enforcing|on)([[:space:]]|$)' <<< "$kysec_status"; then
      kysec_network_active=1
    elif ! grep -Eiq '^[[:space:]]*net[[:space:]]+control[[:space:]]*:[[:space:]]*(off|disabled)([[:space:]]|$)' <<< "$kysec_status"; then
      die 'KYSEC network-control status is unknown; do not start without local security review'
    fi
  elif ! grep -Eiq '^[[:space:]]*kysec[[:space:]]+status:[[:space:]]*(disabled|off|softmode)([[:space:]]|$)' <<< "$kysec_status"; then
    die 'KYSEC status is unknown; do not start without local security review'
  fi
elif [[ -x /usr/sbin/kysec_netctl ]]; then
  die 'KYSEC network-control tool exists but getstatus is unavailable; cannot establish whether approval is required'
fi
if (( kysec_enabled && ! defer_start && ! start_installed )); then
  die 'KYSEC is enabled; use --defer-start and approve installed files before --start-installed'
fi

# Shared root-ownership and non-group/world-writable check used for IPC
# ancestors, installed assets, and trusted input ancestors.
verify_root_controlled() {
  local path="$1" label="${2:-installed path}" require_dir="${3:-0}" owner mode
  if (( require_dir )); then
    [[ -d "$path" && ! -L "$path" ]] || die "$label is not a real directory: $path"
  else
    [[ -e "$path" && ! -L "$path" ]] || die "$label is missing or a symlink: $path"
  fi
  owner="$(stat -c %u "$path")"
  mode="$(stat -c %a "$path")"
  [[ "$owner" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || die "$label is not root-owned or has unknown permissions: $path"
  (( (8#$mode & 022) == 0 )) || die "$label is group/world-writable: $path (mode $mode); remove unsafe write permissions before installing"
}
verify_ipc_ancestor() { verify_root_controlled "$1" "IPC socket ancestor" 1; }
verify_ipc_ancestor /
verify_ipc_ancestor /run
if [[ -e /run/sentinel-agent || -L /run/sentinel-agent ]]; then
  verify_ipc_ancestor /run/sentinel-agent
fi
if [[ -e /run/sentinel-agent/guard || -L /run/sentinel-agent/guard ]]; then
  verify_ipc_ancestor /run/sentinel-agent/guard
fi
if [[ -e /run/sentinel-agent/control || -L /run/sentinel-agent/control ]]; then
  [[ -d /run/sentinel-agent/control && ! -L /run/sentinel-agent/control ]] || die 'Agent control IPC parent is not a real directory'
  [[ "$(stat -c %u /run/sentinel-agent/control)" == "$agent_uid" &&
     "$(stat -c %g /run/sentinel-agent/control)" == "$agent_gid" &&
     "$(stat -c %a /run/sentinel-agent/control)" == 710 ]] || die 'existing Agent control IPC parent must be Agent-owned 0710'
fi
install_dir=/opt/sentinel-agent
state_dir=/var/lib/sentinel-agent
guard_state_dir=/var/lib/sentinel-guard
guard_secret_path="$guard_state_dir/guard.secret"
guard_manifest_path="$guard_state_dir/guard-manifest.json"
guard_audit_path="$guard_state_dir/guard.wal"
agent_audit_path="$state_dir/audit.wal"
control_socket=/run/sentinel-agent/control/control.sock
guard_socket=/run/sentinel-agent/guard/guard.sock
unit_path=/etc/systemd/system/sentinel-guard.service
alias_path=/etc/systemd/system/sentinel-agent.service
autostart_dir=/etc/xdg/autostart
config_path="$state_dir/agent.enc.json"
key_path="$state_dir/config.key"

verify_trusted_input_ancestors() {
  local input="$1" dir
  [[ "$input" == /* && "$(readlink -f -- "$input")" == "$input" ]] || die "trusted input path must be canonical and absolute: $input"
  dir="$(dirname -- "$input")"
  while :; do
    verify_root_controlled "$dir" "trusted input ancestor" 1
    [[ "$dir" == / ]] && break
    dir="$(dirname -- "$dir")"
  done
}

verify_guard_secret() {
  local path="$1"
  [[ -f "$path" && ! -L "$path" ]] || die "Guard key is missing or symlinked: $path"
  [[ "$(stat -c %u "$path")" == 0 && "$(stat -c %a "$path")" == 600 ]] || die 'Guard key must be root-owned mode 0600'
  # KYSEC permits trusted python3 -c but can reject script execution from stdin.
  # The inline program contains no key material; keep the original strict checks.
  local pycode
  pycode="$(cat <<'PY'
import base64, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
if raw.endswith(b'\n'):
    raw = raw[:-1]
if raw.endswith(b'\r'):
    raw = raw[:-1]
try:
    decoded = base64.b64decode(raw, validate=True)
    valid = len(raw) == 44 and len(decoded) == 32 and base64.b64encode(decoded) == raw
except (ValueError, base64.binascii.Error):
    valid = False
if not valid:
    sys.exit(1)
PY
)" || die 'failed to load trusted Guard key validator'
  [[ -n "$pycode" ]] || die 'trusted Guard key validator is empty'
  python3 -c "$pycode" "$path" || die 'Guard key must contain canonical Base64 for exactly 32 bytes'
}

verify_guard_manifest() {
  [[ -f "$guard_manifest_path" && ! -L "$guard_manifest_path" ]] || die 'Guard trusted manifest is missing or symlinked'
  [[ "$(stat -c %u "$guard_manifest_path")" == 0 && "$(stat -c %a "$guard_manifest_path")" == 600 ]] || die 'Guard trusted manifest must be root-owned mode 0600'
  local pycode
  pycode="$(cat <<'PY'
import json, pathlib, re, sys, urllib.parse
manifest_path, guard_ipc, audit_path, enrollment_path = sys.argv[1:]
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result
def load(path):
    raw = pathlib.Path(path).read_bytes()
    if not raw or len(raw) > 65536:
        raise ValueError('JSON length out of bounds')
    value = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(value, dict):
        raise ValueError('expected object')
    return value
m = load(manifest_path)
if set(m) != {'version','agentId','managerUrl','certPin','caPath','caSha256','guardIpc','agentAuditPath'} or type(m['version']) is not int or m['version'] != 2:
    raise ValueError('unexpected manifest fields or version')
if not isinstance(m['agentId'], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}', m['agentId']):
    raise ValueError('invalid Agent ID')
if not isinstance(m['certPin'], str) or not re.fullmatch(r'[0-9a-f]{64}', m['certPin']):
    raise ValueError('invalid cert pin')
if not isinstance(m['managerUrl'], str):
    raise ValueError('invalid manager URL')
u = urllib.parse.urlsplit(m['managerUrl'])
if u.scheme != 'wss' or not u.netloc or u.path != '/ws/agent' or u.query or u.fragment or u.username or u.password:
    raise ValueError('invalid manager URL')
if (m['caPath'],m['caSha256'],m['guardIpc'],m['agentAuditPath']) != ('','',guard_ipc,audit_path):
    raise ValueError('unexpected Guard trust paths')
if enrollment_path:
    e = load(enrollment_path)
    for key in ('agentId','managerUrl','certPin'):
        if e.get(key) != m[key]:
            raise ValueError('manifest differs from trusted enrollment')
PY
)" || die 'failed to load trusted Guard manifest validator'
  [[ -n "$pycode" ]] || die 'trusted Guard manifest validator is empty'
  python3 -c "$pycode" "$guard_manifest_path" "$guard_socket" "$agent_audit_path" "$enrollment_file" || die 'Guard trusted manifest is invalid or disagrees with trusted enrollment'
}

write_guard_manifest() {
  [[ -n "$enrollment_file" ]] || die 'initial Guard trusted manifest requires --enroll-file from the administrator; Agent-owned config cannot bootstrap Guard trust'
  local pycode
  pycode="$(cat <<'PY'
import json, pathlib, sys
enrollment_path, guard_ipc, audit_path = sys.argv[1:]
raw = pathlib.Path(enrollment_path).read_bytes()
if not raw or len(raw) > 65536:
    raise ValueError('enrollment JSON length out of bounds')
def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result
e = json.loads(raw, object_pairs_hook=unique_object)
if not isinstance(e, dict):
    raise ValueError('expected enrollment object')
m = {'version':2,'agentId':e['agentId'],'managerUrl':e['managerUrl'],'certPin':e['certPin'],
     'caPath':'','caSha256':'','guardIpc':guard_ipc,'agentAuditPath':audit_path}
print(json.dumps(m, ensure_ascii=True, separators=(',',':')))
PY
)" || die 'failed to load trusted Guard manifest writer'
  [[ -n "$pycode" ]] || die 'trusted Guard manifest writer is empty'
  local temporary
  temporary="$(mktemp "$guard_state_dir/.guard-manifest.XXXXXX")"
  python3 -c "$pycode" "$enrollment_file" "$guard_socket" "$agent_audit_path" > "$temporary" || { rm -f -- "$temporary"; die 'trusted enrollment cannot generate Guard manifest'; }
  chown root:root "$temporary"
  chmod 0600 "$temporary"
  mv -- "$temporary" "$guard_manifest_path"
  verify_guard_manifest
}

if [[ -n "$guard_secret_file" ]]; then
  verify_trusted_input_ancestors "$guard_secret_file"
  verify_guard_secret "$guard_secret_file"
fi
if [[ -e "$guard_secret_path" || -L "$guard_secret_path" ]]; then
  verify_guard_secret "$guard_secret_path"
  if [[ -n "$guard_secret_file" ]]; then
    cmp -s -- "$guard_secret_file" "$guard_secret_path" || die 'Guard key rotation is not implicit; supplied key differs from installed key'
  fi
elif [[ -z "$guard_secret_file" ]]; then
  die 'first Guard v2 installation requires --guard-secret-file from the manager registration flow'
fi

verify_agent_state() {
  [[ -d "$state_dir" && ! -L "$state_dir" ]] || die 'Agent state directory is missing or symlinked'
  [[ "$(stat -c %u "$state_dir")" == "$agent_uid" && "$(stat -c %g "$state_dir")" == "$agent_gid" && "$(stat -c %a "$state_dir")" == 700 ]] || die 'Agent state directory must be dedicated Agent UID/GID mode 0700'
  for path in "$config_path" "$key_path" "$agent_audit_path" "$agent_audit_path.head" "$agent_audit_path.lock"; do
    if [[ -e "$path" || -L "$path" ]]; then
      [[ -f "$path" && ! -L "$path" ]] || die "Agent state path is not a regular file: $path"
      [[ "$(stat -c %u "$path")" == "$agent_uid" && "$(stat -c %g "$path")" == "$agent_gid" && "$(stat -c %a "$path")" == 600 ]] || die "Agent state file is not dedicated UID/GID 0600: $path"
    fi
  done
}

verify_guard_state() {
  [[ -d "$guard_state_dir" && ! -L "$guard_state_dir" ]] || die 'Guard-only state directory is missing or symlinked'
  [[ "$(stat -c %u "$guard_state_dir")" == 0 && "$(stat -c %a "$guard_state_dir")" == 700 ]] || die 'Guard-only state directory must be root-owned 0700'
  verify_guard_secret "$guard_secret_path"
  verify_guard_manifest
  for path in "$guard_audit_path" "$guard_audit_path.head" "$guard_audit_path.lock"; do
    if [[ -e "$path" || -L "$path" ]]; then
      [[ -f "$path" && ! -L "$path" && "$(stat -c %u "$path")" == 0 && "$(stat -c %a "$path")" == 600 ]] || die "Guard WAL must be root-only regular 0600: $path"
    fi
  done
}

read_install_paths() {
  local metadata parsed owner_uid key_owner
  local inspect_args=(--config "$config_path" --key "$key_path" --inspect-install-paths)
  owner_uid="$(stat -c %u "$config_path")"
  key_owner="$(stat -c %u "$key_path")"
  [[ "$owner_uid" == "$key_owner" ]] || die 'encrypted Agent config and key have different owners'
  if [[ "$owner_uid" == "$agent_uid" ]]; then
    inspect_args+=(--inspect-agent-uid "$agent_uid")
  elif [[ "$owner_uid" != 0 ]]; then
    die 'encrypted Agent config is not owned by root or the dedicated Agent'
  fi
  metadata="$("$install_dir/sentinel-agent" "${inspect_args[@]}")" || die 'cannot inspect encrypted Agent install paths'
  parsed="$(printf '%s' "$metadata" | python3 -c '
import json, sys
try:
    value = json.load(sys.stdin)
    uid = value["desktopUid"]
    paths = [value["controlIpc"], value["auditPath"], value["guardIpc"], value.get("caPath", "")]
    if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0 or uid > 2**32-1:
        raise ValueError("invalid desktop UID")
    if any(not isinstance(path, str) or any(c in path for c in "\r\n") for path in paths):
        raise ValueError("invalid installation path")
    print(uid)
    for path in paths:
        print(path if path else "__EMPTY__")
except (KeyError, TypeError, ValueError, json.JSONDecodeError):
    sys.exit(1)
')" || die 'Agent returned invalid install metadata'
  mapfile -t install_fields <<< "$parsed"
  [[ "${#install_fields[@]}" -eq 5 ]] || die 'Agent install metadata is incomplete'
  desktop_uid="${install_fields[0]}"
  [[ "${install_fields[1]}" == "$control_socket" ]] || die 'configured control IPC is not the dedicated protected socket'
  [[ "${install_fields[2]}" == "$agent_audit_path" ]] || die 'configured Agent WAL is outside the dedicated Agent state directory; migrate it explicitly before upgrading'
  [[ "${install_fields[3]}" == "$guard_socket" || "${install_fields[3]}" == __EMPTY__ ]] || die 'configured Guard IPC is not the root-controlled socket'
  if [[ "${install_fields[4]}" != __EMPTY__ ]]; then
    ca_path="${install_fields[4]}"
    [[ "$ca_path" == /* && -f "$ca_path" && ! -L "$ca_path" ]] || die 'configured CA path is not a regular absolute file'
    [[ "$(stat -c %u "$ca_path")" == 0 ]] || die 'configured CA file must be root-owned'
    ca_mode="$(stat -c %a "$ca_path")"
    (( (8#$ca_mode & 022) == 0 && (8#$ca_mode & 004) != 0 )) || die 'configured CA file must be root-controlled and readable by the Agent'
  fi
}

migrate_agent_state() {
  read_install_paths
  [[ -d "$state_dir" && ! -L "$state_dir" ]] || die 'Agent state directory is missing or symlinked'
  local old_owner
  old_owner="$(stat -c %u "$state_dir")"
  [[ "$old_owner" == 0 || "$old_owner" == "$agent_uid" ]] || die 'Agent state directory has an unexpected owner'
  [[ "$(stat -c %a "$state_dir")" == 700 ]] || die 'Agent state directory must already be private 0700'
  for path in "$config_path" "$key_path" "$agent_audit_path" "$agent_audit_path.head" "$agent_audit_path.lock"; do
    if [[ -e "$path" || -L "$path" ]]; then
      [[ -f "$path" && ! -L "$path" ]] || die "refusing non-regular Agent state file: $path"
      old_owner="$(stat -c %u "$path")"
      [[ "$old_owner" == 0 || "$old_owner" == "$agent_uid" ]] || die "Agent state file has an unexpected owner: $path"
      [[ "$(stat -c %a "$path")" == 600 ]] || die "Agent state file must already be private 0600: $path"
      chown "$agent_user:$control_group" "$path"
      chmod 0600 "$path"
    fi
  done
  chown "$agent_user:$control_group" "$state_dir"
  chmod 0700 "$state_dir"
  verify_agent_state
  if [[ "$desktop_uid" != 0 ]]; then
    local desktop_user
    desktop_user="$(getent passwd "$desktop_uid" | cut -d: -f1)"
    [[ -n "$desktop_user" && "$(id -u "$desktop_user")" == "$desktop_uid" ]] || die 'enrolled desktop UID has no local account'
    if [[ " $(id -G "$desktop_user") " != *" $agent_gid "* ]]; then
      usermod -a -G "$control_group" "$desktop_user"
    fi
    [[ " $(id -G "$desktop_user") " == *" $agent_gid "* ]] || die 'desktop user did not join dedicated control group'
    printf 'Desktop user %s must log out and in again before tray IPC group membership takes effect.\n' "$desktop_user"
  fi
}

# Do not mark a blocked KYSEC executable as installed. Starting is deliberately
# separate from enabling: an approval failure cannot leave a reboot loop.
start_supervisor() {
  systemctl daemon-reload
  systemctl start sentinel-guard.service
  systemctl is-active --quiet sentinel-guard.service || die 'sentinel guard did not start'
  local guard_pid
  guard_pid="$(systemctl show sentinel-guard.service -p MainPID --value)"
  [[ "$guard_pid" =~ ^[1-9][0-9]*$ ]] || die 'sentinel guard has no running main process'
  sleep 5
  systemctl is-active --quiet sentinel-guard.service || die 'sentinel guard did not remain active after startup'
  [[ "$(systemctl show sentinel-guard.service -p MainPID --value)" == "$guard_pid" ]] || die 'sentinel guard restarted during installation; inspect journalctl before treating it as installed'
  systemctl enable sentinel-guard.service
  [[ -L "$alias_path" && "$(readlink -f "$alias_path")" == "$unit_path" ]] || die 'systemd did not install sentinel-agent.service as the guard alias'
  if (( immutable )); then
    command -v chattr >/dev/null 2>&1 || die 'chattr is unavailable; immutability was requested'
    for binary in "${binaries[@]}"; do chattr +i "$install_dir/$binary"; done
  fi
  verify_agent_state
  verify_guard_state
}

unit_property() {
  systemctl show "$1" -p "$2" --value 2>/dev/null
}

assert_no_independent_agent_unit() {
  local load fragment active file_state
  [[ ! -e "$alias_path" && ! -L "$alias_path" ]] || die 'sentinel-agent.service alias must be absent while deferred'
  load="$(unit_property sentinel-agent.service LoadState)" || die 'cannot inspect Agent unit load state'
  fragment="$(unit_property sentinel-agent.service FragmentPath)" || die 'cannot inspect Agent unit path'
  active="$(unit_property sentinel-agent.service ActiveState)" || die 'cannot inspect Agent unit activity'
  file_state="$(unit_property sentinel-agent.service UnitFileState)" || die 'cannot inspect Agent unit enable state'
  [[ "$load" == not-found && -z "$fragment" && "$active" == inactive && -z "$file_state" ]] || die 'independent Agent unit remains loaded, enabled, or active'
}

assert_deferred_guard_unit() {
  local load fragment active file_state
  load="$(unit_property sentinel-guard.service LoadState)" || die 'cannot inspect Guard unit load state'
  fragment="$(unit_property sentinel-guard.service FragmentPath)" || die 'cannot inspect Guard unit path'
  active="$(unit_property sentinel-guard.service ActiveState)" || die 'cannot inspect Guard unit activity'
  file_state="$(unit_property sentinel-guard.service UnitFileState)" || die 'cannot inspect Guard unit enable state'
  [[ "$load" == loaded && "$fragment" == "$unit_path" && "$active" == inactive && "$file_state" == disabled ]] || die 'deferred Guard unit is not the expected disabled, inactive local unit'
  [[ ! -e /etc/systemd/system/multi-user.target.wants/sentinel-guard.service && ! -L /etc/systemd/system/multi-user.target.wants/sentinel-guard.service ]] || die 'Guard enable symlink remains during deferred approval'
  assert_no_independent_agent_unit
}

for path in "$install_dir" "$state_dir" "$guard_state_dir" "$guard_secret_path" "$guard_manifest_path" "$guard_audit_path" "$guard_audit_path.head" "$guard_audit_path.lock" "$unit_path" "$autostart_dir" "$autostart_dir/sentinel-tray.desktop" "$config_path" "$key_path" "$agent_audit_path" "$agent_audit_path.head" "$agent_audit_path.lock" "$install_dir/SHA256SUMS" "$install_dir/KYSEC.md"; do
  [[ ! -L "$path" ]] || die "refusing symlinked install path: $path"
done
if [[ -e "$guard_state_dir" ]]; then
  [[ -d "$guard_state_dir" && "$(stat -c %u "$guard_state_dir")" == 0 &&
     "$(stat -c %a "$guard_state_dir")" == 700 ]] || die 'existing Guard-only state directory must already be root-owned 0700'
fi
if [[ -e "$state_dir" ]]; then
  [[ -d "$state_dir" && "$(stat -c %a "$state_dir")" == 700 ]] || die 'existing Agent state directory must already be private 0700'
  state_owner="$(stat -c %u "$state_dir")"
  [[ "$state_owner" == 0 || "$state_owner" == "$agent_uid" ]] || die 'existing Agent state directory has an unexpected owner'
fi
if [[ -e "$alias_path" || -L "$alias_path" ]]; then
  if [[ ! -L "$alias_path" || "$(readlink -f "$alias_path")" != "$unit_path" ]]; then
    die 'sentinel-agent.service is an independent unit; remove it through an approved maintenance plan before installing the supervised alias'
  fi
fi
for binary in "${binaries[@]}"; do
  [[ ! -L "$install_dir/$binary" ]] || die "refusing symlinked binary target: $binary"
done

if [[ -n "$enrollment_file" ]]; then
  verify_trusted_input_ancestors "$enrollment_file"
  [[ -f "$enrollment_file" && ! -L "$enrollment_file" ]] || die 'trusted enrollment must be a regular non-symlink file'
  file_mode="$(stat -c %a "$enrollment_file")"
  [[ "$(stat -c %u "$enrollment_file")" == 0 && "$file_mode" =~ ^[0-7]{3,4}$ ]] || die 'trusted enrollment must be root-owned with known mode'
  (( (8#$file_mode & 077) == 0 )) || die 'trusted enrollment must be root-only (mode 0600 or stricter)'
fi
if [[ ! -e "$guard_manifest_path" && -z "$enrollment_file" ]]; then
  die 'existing Agent-owned config cannot bootstrap Guard trust; supply protected --enroll-file to create the trusted manifest'
fi
if [[ -e "$guard_manifest_path" ]]; then
  verify_guard_manifest
fi
if [[ -e "$config_path" || -e "$key_path" ]]; then
  [[ -f "$config_path" && -f "$key_path" ]] || die 'encrypted config and key must both exist'
else
  [[ -n "$enrollment_file" ]] || die 'first installation requires a trusted --enroll-file'
fi

if (( start_installed )); then
  [[ -d "$install_dir" && -d "$state_dir" && -d "$guard_state_dir" && -f "$unit_path" ]] || die 'deferred installation is incomplete'
  verify_root_controlled "$install_dir"
  verify_guard_state
  verify_root_controlled "$unit_path"
  verify_root_controlled "$install_dir/SHA256SUMS"
  grep -Fxq "ExecStart=/opt/sentinel-agent/sentinel-guard --config $config_path --key $key_path --guard-secret $guard_secret_path --guard-manifest $guard_manifest_path --guard-audit $guard_audit_path --agent-uid $agent_uid --agent-gid $agent_gid --agent /opt/sentinel-agent/sentinel-agent" "$unit_path" || die 'installed guard unit has an unexpected ExecStart'
  grep -Fxq 'Restart=always' "$unit_path" || die 'installed guard unit lacks Restart=always'
  for binary in "${binaries[@]}"; do verify_root_controlled "$install_dir/$binary"; done
  (cd "$install_dir" && sha256sum --strict -c SHA256SUMS) || die 'installed binary integrity check failed'
  # On KYSEC hosts the security.ksip execution label is attached to the
  # installed inode. Copying or updating a binary invalidates old approval.
  # Refuse to start when any label exists but is not individually verified.
  kysec_labels=0
  if command -v getfattr >/dev/null 2>&1; then
    for binary in "${binaries[@]}"; do
      kysec_label="$(getfattr --only-values -n security.ksip "$install_dir/$binary" 2>/dev/null || true)"
      if [[ -n "$kysec_label" ]]; then
        (( kysec_labels += 1 ))
        [[ "$kysec_label" =~ ^[^:]*:[^:]*:verified:[^:]+$ ]] || die "KYSEC has not individually verified $binary; approve its installed SHA-256 before starting"
      fi
    done
  elif (( kysec_enabled )); then
    die 'getfattr is required to inspect KYSEC execution labels before --start-installed'
  fi
  (( kysec_labels == 0 || kysec_labels == ${#binaries[@]} )) || die 'KYSEC labels are incomplete; approve all four installed binaries'
  if (( kysec_enabled && kysec_labels != ${#binaries[@]} )); then
    die 'KYSEC is enabled but not all four installed binaries have individually verified execution labels'
  fi
  if (( kysec_network_active && ! approve_kysec_network )); then
    die 'KYSEC network control is active; use --approve-kysec-network after local approval of the exact installed agent and guard hashes'
  fi
  if (( approve_kysec_network && ! kysec_network_active )); then
    die '--approve-kysec-network was requested but KYSEC network control is not active'
  fi
  if [[ ! -e "$config_path" ]]; then
    "$install_dir/sentinel-agent" --config "$config_path" --key "$key_path" --enroll-stdin < "$enrollment_file"
  fi
  migrate_agent_state
  if (( kysec_network_active )); then
    netctl_tool="$(command -v kysec_netctl || true)"
    if [[ -z "$netctl_tool" && -x /usr/sbin/kysec_netctl ]]; then netctl_tool=/usr/sbin/kysec_netctl; fi
    [[ -n "$netctl_tool" && -x "$netctl_tool" ]] || die 'KYSEC network control is active but kysec_netctl is unavailable; use the local security administration tool to grant only the two exact installed files'
    for binary in sentinel-agent sentinel-guard; do
      "$netctl_tool" --set -a "$install_dir/$binary" -s allow -n "SentinelInspect-$binary" || die "KYSEC network approval failed for $binary"
    done
    printf 'KYSEC network policy requested for two exact installed files. Verify WSS and heartbeat at runtime; command success alone is not proof of connectivity.\n'
  fi
  start_supervisor
  printf 'Started verified LingJing Agent after local KYSEC approval.\n'
  exit 0
fi

# Stage source binaries into an isolated root-owned 0700 directory and verify
# SHA256SUMS inside the private copy to eliminate TOCTOU even when an operator
# unpacked the release archive in a normal home or staging directory.
stage_dir="$(mktemp -d /opt/.sentinel-stage.XXXXXX)"
fresh_enroll=0
cleanup_on_exit() {
  rm -rf -- "$stage_dir"
  if (( fresh_enroll )); then
    rm -f -- "$config_path" "$key_path"
  fi
}
trap cleanup_on_exit EXIT
chmod 0700 "$stage_dir"
chown root:root "$stage_dir"
printf '%s\n' "$clean_sums" > "$stage_dir/SHA256SUMS"
chmod 0644 "$stage_dir/SHA256SUMS"
for binary in "${binaries[@]}"; do
  [[ -f "$source_dir/$binary" && ! -L "$source_dir/$binary" ]] || die "missing regular binary: $binary"
  install -o root -g root -m 0755 "$source_dir/$binary" "$stage_dir/$binary"
done
(cd "$stage_dir" && sha256sum --strict -c SHA256SUMS) || die 'staged binary integrity check failed'
source_dir="$stage_dir"

# A reboot during a partially copied upgrade must not start mixed binaries.
# Keep the supervisor disabled throughout the deferred approval window.
if (( defer_start )); then
  if [[ -e "$unit_path" ]]; then
    [[ -f "$unit_path" && ! -L "$unit_path" ]] || die 'existing supervisor unit is not a regular file'
    verify_root_controlled "$unit_path"
    existing_load="$(unit_property sentinel-guard.service LoadState)" || die 'cannot inspect existing supervisor load state'
    existing_fragment="$(unit_property sentinel-guard.service FragmentPath)" || die 'cannot inspect existing supervisor unit path'
    existing_active="$(unit_property sentinel-guard.service ActiveState)" || die 'cannot inspect existing supervisor activity'
    [[ "$existing_load" == loaded && "$existing_fragment" == "$unit_path" && "$existing_active" == inactive ]] || die 'existing supervisor is active or not the trusted inactive local unit'
    alias_load="$(unit_property sentinel-agent.service LoadState)" || die 'cannot inspect existing Agent alias load state'
    alias_fragment="$(unit_property sentinel-agent.service FragmentPath)" || die 'cannot inspect existing Agent alias path'
    alias_active="$(unit_property sentinel-agent.service ActiveState)" || die 'cannot inspect existing Agent alias activity'
    [[ "$alias_active" == inactive ]] || die 'Agent alias is active before deferred approval'
    [[ ( "$alias_load" == not-found && -z "$alias_fragment" ) || ( "$alias_load" == loaded && "$alias_fragment" == "$unit_path" ) ]] || die 'unexpected independent Agent unit before deferred approval'
    systemctl disable sentinel-guard.service || die 'failed to disable existing supervisor before deferred approval'
    systemctl daemon-reload || die 'failed to reload units after disabling supervisor'
    assert_deferred_guard_unit
  else
    [[ ! -L "$unit_path" ]] || die 'refusing symlinked supervisor unit'
    # A clean first install has no unit to disable. Require both names to be
    # genuinely not-found; do not turn a D-Bus/query failure into a pass.
    guard_load="$(unit_property sentinel-guard.service LoadState)" || die 'cannot inspect absent supervisor unit'
    guard_fragment="$(unit_property sentinel-guard.service FragmentPath)" || die 'cannot inspect absent supervisor path'
    guard_active="$(unit_property sentinel-guard.service ActiveState)" || die 'cannot inspect absent supervisor activity'
    guard_file_state="$(unit_property sentinel-guard.service UnitFileState)" || die 'cannot inspect absent supervisor enable state'
    [[ "$guard_load" == not-found && -z "$guard_fragment" && "$guard_active" == inactive && -z "$guard_file_state" ]] || die 'another supervisor unit is loaded, enabled, or active'
    [[ ! -e /etc/systemd/system/multi-user.target.wants/sentinel-guard.service && ! -L /etc/systemd/system/multi-user.target.wants/sentinel-guard.service ]] || die 'stale Guard enable symlink would start during deferred approval'
    assert_no_independent_agent_unit
  fi
fi

printf 'Ensuring separate Agent/Guard state and IPC directories exist.\n'
install -d -o root -g root -m 0755 "$install_dir" "$autostart_dir" /etc/systemd/system /run/sentinel-agent
if [[ ! -e "$state_dir" ]]; then
  install -d -o root -g root -m 0700 "$state_dir"
fi
install -d -o root -g root -m 0700 "$guard_state_dir"
install -d -o root -g root -m 0711 /run/sentinel-agent/guard
install -d -o "$agent_user" -g "$control_group" -m 0710 /run/sentinel-agent/control
if [[ ! -e "$guard_secret_path" ]]; then
  install -o root -g root -m 0600 "$guard_secret_file" "$guard_secret_path"
fi
if [[ ! -e "$guard_manifest_path" ]]; then
  write_guard_manifest
fi
verify_guard_state
verify_ipc_ancestor /run/sentinel-agent
verify_ipc_ancestor /run/sentinel-agent/guard
for binary in "${binaries[@]}"; do
  install -o root -g root -m 0755 "$source_dir/$binary" "$install_dir/$binary"
done
install -o root -g root -m 0644 "$source_dir/SHA256SUMS" "$install_dir/SHA256SUMS"
cat > "$install_dir/KYSEC.md" <<'KYSEC'
# 麒麟 OS V10 / KYSEC 受控检查端指引

检查端仅运行内置只读采集/探针。启用 KYSEC 执行控制的主机，应由本机安全管理员
依据 SHA256SUMS 精确放行 sentinel-agent、sentinel-guard、sentinel-tray、sentinel-ctl
四个二进制及所选 SBOM 采集范围所需的只读系统命令；升级后重新审核哈希。
不要关闭 KYSEC，也不要授予通用 shell 或写配置权限。

KYSEC 联网控制是独立策略。执行标签 verified 仍可能因 KYSEC_NETCTL 拒绝联网。
本机安全管理员确认两个已安装二进制的哈希及执行标签后，使用
install.sh --start-installed --approve-kysec-network，仅对 sentinel-agent 与
sentinel-guard 的精确路径设置联网许可；若本机 netctl 工具不可用则安装器拒绝启动。
服务启动后必须实测 WSS 握手、心跳及管理端只读任务，不能把授权命令成功视为联通。

sentinel-guard.service 是唯一启动单元，并以子进程方式监护 sentinel-agent。
sentinel-agent.service 仅为该单元别名，禁止再启动独立的第二个 agent 服务。
Linux 控制 Socket 位于 /run/sentinel-agent/control/control.sock；安装器使用
独立的 Agent:控制组 0710 目录与 0660 Socket，并把 enrollment JSON 中的
desktopUid 所对应桌面用户加入控制组。桌面用户需要重新登录才可使用托盘。
无桌面主机可保持 desktopUid=0，由 root 使用 sentinel-ctl exit [--offline]。
Guard 密钥、可信 manifest 和 WAL 仅在 /var/lib/sentinel-guard（root:root 0700），Agent 的
私有配置与 WAL 位于 /var/lib/sentinel-agent（专用非登录 UID 0700）。

Go 客户端同时验证 X.509 信任链与 certPin。内网自签 manager 叶子证书或私有 CA
证书须先经带外核对指纹，再使用 --ca-file 加入系统信任库；禁止拷贝 CA 私钥。
如证书已获系统信任，可改用 --use-system-ca。

可选 --immutable 在安装后对四个可执行文件执行 chattr +i。升级前必须完成授权
8 位码退出，并由 root 按本机变更流程执行 chattr -i，随后重装与重新核对哈希。
KYSEC
chown root:root "$install_dir/KYSEC.md"
chmod 0644 "$install_dir/KYSEC.md"
if [[ ! -e "$config_path" ]] && (( ! defer_start )); then
  fresh_enroll=1
  "$install_dir/sentinel-agent" --config "$config_path" --key "$key_path" --enroll-stdin < "$enrollment_file"
fi

if [[ -n "$ca_file" ]]; then
  if command -v update-ca-certificates >/dev/null 2>&1; then
    ca_dest=/usr/local/share/ca-certificates/sentinel-manager.crt
    [[ ! -L "$(dirname "$ca_dest")" ]] || die 'refusing symlinked CA trust directory'
    install -d -o root -g root -m 0755 "$(dirname "$ca_dest")"
    [[ ! -L "$ca_dest" ]] || die "refusing symlinked CA target: $ca_dest"
    install -o root -g root -m 0644 "$ca_file" "$ca_dest"
    update-ca-certificates
  elif command -v update-ca-trust >/dev/null 2>&1; then
    ca_dest=/etc/pki/ca-trust/source/anchors/sentinel-manager.crt
    [[ ! -L "$(dirname "$ca_dest")" ]] || die 'refusing symlinked CA trust directory'
    install -d -o root -g root -m 0755 "$(dirname "$ca_dest")"
    [[ ! -L "$ca_dest" ]] || die "refusing symlinked CA target: $ca_dest"
    install -o root -g root -m 0644 "$ca_file" "$ca_dest"
    update-ca-trust extract
  else
    die 'no supported system trust updater is available; trust the manager certificate through an approved local mechanism and use --use-system-ca'
  fi
  printf 'Trusted manager certificate DER SHA-256: '
  openssl x509 -in "$ca_file" -outform DER | sha256sum | cut -d ' ' -f 1
fi
if [[ -e "$config_path" ]]; then
  migrate_agent_state
  fresh_enroll=0
else
  chown "$agent_user:$control_group" "$state_dir"
  chmod 0700 "$state_dir"
fi

cat > "$unit_path" <<'UNIT'
[Unit]
Description=LingJing Inspect (灵镜探针) protected check-agent supervisor
Documentation=file:/opt/sentinel-agent/KYSEC.md
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0
RefuseManualStop=yes

[Service]
Type=simple
User=root
Group=root
ExecStart=/opt/sentinel-agent/sentinel-guard --config /var/lib/sentinel-agent/agent.enc.json --key /var/lib/sentinel-agent/config.key --guard-secret /var/lib/sentinel-guard/guard.secret --guard-manifest /var/lib/sentinel-guard/guard-manifest.json --guard-audit /var/lib/sentinel-guard/guard.wal --agent-uid AGENT_UID_PLACEHOLDER --agent-gid AGENT_GID_PLACEHOLDER --agent /opt/sentinel-agent/sentinel-agent
Restart=always
RestartSec=3s
RestartPreventExitStatus=42 43
SuccessExitStatus=42 43
RuntimeDirectory=sentinel-agent
RuntimeDirectoryMode=0755
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=10s

[Install]
WantedBy=multi-user.target
Alias=sentinel-agent.service
UNIT
sed -i "s/AGENT_UID_PLACEHOLDER/$agent_uid/; s/AGENT_GID_PLACEHOLDER/$agent_gid/" "$unit_path"
chown root:root "$unit_path"
chmod 0644 "$unit_path"
cat > "$autostart_dir/sentinel-tray.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=灵镜探针 (LingJing Agent)
Comment=Protected check-agent exit authorization
Exec=/opt/sentinel-agent/sentinel-tray --ipc /run/sentinel-agent/control/control.sock
Terminal=false
NoDisplay=false
X-GNOME-Autostart-enabled=true
OnlyShowIn=UKUI;GNOME;
DESKTOP
chown root:root "$autostart_dir/sentinel-tray.desktop"
chmod 0644 "$autostart_dir/sentinel-tray.desktop"
if (( defer_start )); then
  (cd "$install_dir" && sha256sum --strict -c SHA256SUMS) || die 'installed binary integrity check failed'
  systemctl daemon-reload || die 'failed to reload deferred supervisor unit'
  assert_deferred_guard_unit
  verify_agent_state
  verify_guard_state
  printf 'Installed verified binaries but left the service stopped and disabled. Approve each installed binary locally against %s/SHA256SUMS, then rerun this script with --start-installed.\n' "$install_dir"
  exit 0
fi
start_supervisor

printf 'Installed supervised LingJing Agent (灵镜探针). Unit aliases: sentinel-guard.service = sentinel-agent.service\n'
printf 'Encrypted identity: %s (key: %s)\n' "$config_path" "$key_path"
printf 'The desktop tray is available for UKUI/GNOME sessions with the enrolled desktopUid.\n'
