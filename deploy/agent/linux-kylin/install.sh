#!/usr/bin/env bash
set -euo pipefail
umask 077

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
source_dir="$script_dir/bin"
enrollment_file=""
ca_file=""
use_system_ca=0
check_only=0
immutable=0

usage() {
  cat >&2 <<'USAGE'
usage: install.sh [--source BIN_DIR] [--enroll-file ROOT_ONLY_JSON]
                  (--ca-file MANAGER_CERT_OR_PRIVATE_CA_PEM | --use-system-ca)
                  [--immutable] [--check]

The bundle's bin/ must contain four Linux binaries and SHA256SUMS. On first
installation, --enroll-file is required. Its JSON must contain managerUrl,
agentId, token, certPin, deviceSecret, bootId, version, guardIpc, auditPath,
controlIpc and the intended desktopUid. It is consumed only through stdin to
create an encrypted config and a separate private key; the plaintext is not
copied into /opt or /var/lib.
USAGE
}

die() { printf 'sentinel install: %s\n' "$*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    --source|--enroll-file|--ca-file)
      (( $# >= 2 )) || { usage; exit 2; }
      case "$1" in
        --source) source_dir="$2" ;;
        --enroll-file) enrollment_file="$2" ;;
        --ca-file) ca_file="$2" ;;
      esac
      shift 2
      ;;
    --use-system-ca) use_system_ca=1; shift ;;
    --immutable) immutable=1; shift ;;
    --check) check_only=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done
if [[ -n "$ca_file" && "$use_system_ca" -eq 1 ]]; then die 'choose --ca-file or --use-system-ca, not both'; fi
if [[ -z "$ca_file" && "$use_system_ca" -eq 0 && "$check_only" -eq 0 ]]; then die 'choose --ca-file for self-signed TLS or --use-system-ca for an already trusted private CA'; fi
if [[ -n "$ca_file" ]]; then
  [[ -f "$ca_file" && ! -L "$ca_file" ]] || die "CA PEM is missing or a symlink: $ca_file"
  command -v openssl >/dev/null 2>&1 || die 'openssl is required to validate the supplied manager certificate'
  openssl x509 -in "$ca_file" -noout >/dev/null 2>&1 || die 'invalid manager CA PEM'
  openssl x509 -in "$ca_file" -checkend 0 -noout >/dev/null 2>&1 || die 'manager CA PEM is expired'
fi

for command in sha256sum install stat cat; do
  command -v "$command" >/dev/null 2>&1 || die "missing required command: $command"
done
[[ -d "$source_dir" && ! -L "$source_dir" ]] || die "binary source directory is missing or a symlink: $source_dir"
source_dir="$(cd "$source_dir" && pwd -P)"
[[ -f "$source_dir/SHA256SUMS" && ! -L "$source_dir/SHA256SUMS" ]] || die 'SHA256SUMS is missing or a symlink'

binaries=(sentinel-agent sentinel-guard sentinel-tray sentinel-ctl)
[[ "$(wc -l < "$source_dir/SHA256SUMS")" -eq 4 ]] || die 'SHA256SUMS must contain exactly four entries'
for binary in "${binaries[@]}"; do
  [[ -f "$source_dir/$binary" && ! -L "$source_dir/$binary" ]] || die "missing regular binary: $binary"
  [[ "$(grep -Ec "^[0-9a-fA-F]{64} [ *]${binary}$" "$source_dir/SHA256SUMS")" -eq 1 ]] || die "SHA256SUMS has no unique entry for $binary"
done
(cd "$source_dir" && sha256sum --strict -c SHA256SUMS) || die 'binary integrity check failed'
if (( check_only )); then
  printf 'Linux agent package verified: %s\n' "$source_dir"
  exit 0
fi

[[ "$EUID" -eq 0 ]] || die 'installation requires root'
command -v systemctl >/dev/null 2>&1 || die 'systemd/systemctl is required'
if systemctl is-active --quiet sentinel-guard.service; then
  die 'guard is active; complete the authorized 8-digit exit before upgrading'
fi

install_dir=/opt/sentinel-agent
state_dir=/var/lib/sentinel-agent
unit_path=/etc/systemd/system/sentinel-guard.service
alias_path=/etc/systemd/system/sentinel-agent.service
autostart_dir=/etc/xdg/autostart
config_path="$state_dir/agent.enc.json"
key_path="$state_dir/config.key"

for path in "$install_dir" "$state_dir" "$unit_path" "$autostart_dir" "$autostart_dir/sentinel-tray.desktop" "$config_path" "$key_path" "$install_dir/SHA256SUMS" "$install_dir/KYSEC.md"; do
  [[ ! -L "$path" ]] || die "refusing symlinked install path: $path"
done
if [[ -e "$alias_path" || -L "$alias_path" ]]; then
  if [[ ! -L "$alias_path" || "$(readlink -f "$alias_path")" != "$unit_path" ]]; then
    die 'sentinel-agent.service is an independent unit; remove it through an approved maintenance plan before installing the supervised alias'
  fi
fi
for binary in "${binaries[@]}"; do
  [[ ! -L "$install_dir/$binary" ]] || die "refusing symlinked binary target: $binary"
done

if [[ -e "$config_path" || -e "$key_path" ]]; then
  [[ -f "$config_path" && -f "$key_path" ]] || die 'encrypted config and key must both exist'
else
  [[ -n "$enrollment_file" && -f "$enrollment_file" && ! -L "$enrollment_file" ]] || die 'first installation requires a regular --enroll-file'
  file_mode="$(stat -c %a "$enrollment_file")"
  [[ "$(stat -c %u "$enrollment_file")" == 0 ]] || die 'enrollment JSON must be owned by root'
  [[ "$file_mode" =~ ^[0-7]{3,4}$ ]] || die 'cannot verify enrollment file mode'
  (( (8#$file_mode & 077) == 0 )) || die 'enrollment JSON must be root-only (mode 0600 or stricter)'
fi

install -d -o root -g root -m 0755 "$install_dir" "$autostart_dir"
install -d -o root -g root -m 0700 "$state_dir"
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

sentinel-guard.service 是唯一启动单元，并以子进程方式监护 sentinel-agent。
sentinel-agent.service 仅为该单元别名，禁止再启动独立的第二个 agent 服务。
Linux 控制 Socket 位于 /run/sentinel-agent/control.sock；非 root 桌面托盘要使用
受保护的 enrollment JSON 中的 desktopUid 设置目标桌面用户数字 UID。无桌面主机
可保持 desktopUid=0，由 root 使用 sentinel-ctl exit [--offline]。

Go 客户端同时验证 X.509 信任链与 certPin。内网自签 manager 叶子证书或私有 CA
证书须先经带外核对指纹，再使用 --ca-file 加入系统信任库；禁止拷贝 CA 私钥。
如证书已获系统信任，可改用 --use-system-ca。

可选 --immutable 在安装后对四个可执行文件执行 chattr +i。升级前必须完成授权
8 位码退出，并由 root 按本机变更流程执行 chattr -i，随后重装与重新核对哈希。
KYSEC
chown root:root "$install_dir/KYSEC.md"
chmod 0644 "$install_dir/KYSEC.md"
if [[ ! -e "$config_path" ]]; then
  "$install_dir/sentinel-agent" --config "$config_path" --key "$key_path" --enroll-stdin < "$enrollment_file"
fi
chown root:root "$config_path" "$key_path"
chmod 0600 "$config_path" "$key_path"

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

cat > "$unit_path" <<'UNIT'
[Unit]
Description=SentinelInspect protected check-agent supervisor
Documentation=file:/opt/sentinel-agent/KYSEC.md
Wants=network-online.target
After=network-online.target
RefuseManualStop=yes

[Service]
Type=simple
User=root
Group=root
ExecStart=/opt/sentinel-agent/sentinel-guard --config /var/lib/sentinel-agent/agent.enc.json --key /var/lib/sentinel-agent/config.key --agent /opt/sentinel-agent/sentinel-agent
Restart=always
RestartSec=3s
RestartPreventExitStatus=42 43
RuntimeDirectory=sentinel-agent
RuntimeDirectoryMode=0755
StateDirectory=sentinel-agent
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=10s

[Install]
WantedBy=multi-user.target
Alias=sentinel-agent.service
UNIT
chown root:root "$unit_path"
chmod 0644 "$unit_path"
cat > "$autostart_dir/sentinel-tray.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=SentinelInspect Check Agent
Comment=Protected check-agent exit authorization
Exec=/opt/sentinel-agent/sentinel-tray --ipc /run/sentinel-agent/control.sock
Terminal=false
NoDisplay=false
X-GNOME-Autostart-enabled=true
OnlyShowIn=UKUI;GNOME;
DESKTOP
chown root:root "$autostart_dir/sentinel-tray.desktop"
chmod 0644 "$autostart_dir/sentinel-tray.desktop"
systemctl daemon-reload
systemctl enable sentinel-guard.service
[[ -L "$alias_path" && "$(readlink -f "$alias_path")" == "$unit_path" ]] || die 'systemd did not install sentinel-agent.service as the guard alias'
if (( immutable )); then
  command -v chattr >/dev/null 2>&1 || die 'chattr is unavailable; immutability was requested'
  for binary in "${binaries[@]}"; do chattr +i "$install_dir/$binary"; done
fi
systemctl start sentinel-guard.service
systemctl is-active --quiet sentinel-guard.service || die 'sentinel guard did not start'

printf 'Installed supervised SentinelInspect agent. Unit aliases: sentinel-guard.service = sentinel-agent.service\n'
printf 'Encrypted identity: %s (key: %s)\n' "$config_path" "$key_path"
printf 'The desktop tray is available for UKUI/GNOME sessions with the enrolled desktopUid.\n'
