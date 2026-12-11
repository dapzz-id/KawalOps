#!/usr/bin/env bash
# KawalOps Server Security Agent — One-Line Installer (Read-Only Mode Only)
# Mengunduh static binary dari Cloudflare R2 Direct Presigned URL, memverifikasi
# SHA-256 & tanda tangan Ed25519 SEBELUM eksekusi, mendaftarkan token enrollment,
# dan mengaktifkan systemd service `kawalops-agent.service` (--mode=readonly).
# Contoh penggunaan:
#   curl -fsSL <installer-url> | sudo KAWALOPS_ORIGIN='https://api.kwo.neuracakrawira.asia' ... bash -s -- --mode=readonly

set -euo pipefail

AGENT_USER="kawalops-agent"
AGENT_BIN="/usr/local/bin/kawalops-agent"
STATE_DIR="/var/lib/kawalops-agent"
CONF_DIR="/etc/kawalops-agent"
ENV_FILE="${CONF_DIR}/agent.env"
REMEDIATION_KEY_FILE="${CONF_DIR}/remediation-public.env"
SERVICE_FILE="/etc/systemd/system/kawalops-agent.service"

ORIGIN="${KAWALOPS_ORIGIN:-https://api.kwo.neuracakrawira.asia}"
TENANT_ID="${KAWALOPS_TENANT_ID:-}"
ENROLLMENT_TOKEN="${KAWALOPS_ENROLLMENT_TOKEN:-}"
EXPECTED_AGENT_ID="${KAWALOPS_EXPECTED_AGENT_ID:-}"
UPDATE=0
PREPARE_SSH=0
PREPARE_MANAGED_SSH=0
NGINX_ORIGIN=""
NGINX_PORT=443
PUBKEY_PEM="${KAWALOPS_RELEASE_PUBKEY_PEM:-}"
REMEDIATION_PUBLIC_KEY="${KAWALOPS_REMEDIATION_PUBLIC_KEY:-}"
REMEDIATION_KEY_FINGERPRINT="${KAWALOPS_REMEDIATION_KEY_FINGERPRINT:-}"
BINARY_URL="${KAWALOPS_BINARY_URL:-}"
SHA256_URL="${KAWALOPS_SHA256_URL:-}"
SIG_URL="${KAWALOPS_SIG_URL:-}"
X86_64_BINARY_URL="${KAWALOPS_X86_64_BINARY_URL:-}"
X86_64_SHA256_URL="${KAWALOPS_X86_64_SHA256_URL:-}"
X86_64_SIG_URL="${KAWALOPS_X86_64_SIG_URL:-}"
AARCH64_BINARY_URL="${KAWALOPS_AARCH64_BINARY_URL:-}"
AARCH64_SHA256_URL="${KAWALOPS_AARCH64_SHA256_URL:-}"
AARCH64_SIG_URL="${KAWALOPS_AARCH64_SIG_URL:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --origin) ORIGIN="$2"; shift 2 ;;
    --tenant-id) TENANT_ID="$2"; shift 2 ;;
    --token) ENROLLMENT_TOKEN="$2"; shift 2 ;;
    --binary-url) BINARY_URL="$2"; shift 2 ;;
    --sha256-url) SHA256_URL="$2"; shift 2 ;;
    --sig-url) SIG_URL="$2"; shift 2 ;;
    --pubkey-pem) PUBKEY_PEM="$2"; shift 2 ;;
    --update) UPDATE=1; shift ;;
    --prepare-ssh) PREPARE_SSH=1; shift ;;
    --prepare-managed-ssh) PREPARE_MANAGED_SSH=1; shift ;;
    --nginx-origin) NGINX_ORIGIN="$2"; shift 2 ;;
    --nginx-port) NGINX_PORT="$2"; shift 2 ;;
    --mode=readonly) shift ;;
    --mode=*)
      echo "[ERROR] Hanya --mode=readonly yang diizinkan pada instalasi Fase 1." >&2
      exit 1
      ;;
    *)
      echo "[ERROR] Argumen tidak dikenal: $1" >&2
      exit 1
      ;;
  esac
done

if [[ ! "${REMEDIATION_PUBLIC_KEY}" =~ ^[a-f0-9]{64}$ || ! "${REMEDIATION_KEY_FINGERPRINT}" =~ ^[a-f0-9]{64}$ ]] ||
   [ "$(printf '%s' "${REMEDIATION_PUBLIC_KEY}" | sha256sum | awk '{print $1}')" != "${REMEDIATION_KEY_FINGERPRINT}" ]; then
  echo "[ERROR] Public key remediasi tidak cocok dengan fingerprint dari dashboard." >&2
  exit 1
fi

REMEDIATION_KEY_LINE="KAWALOPS_AGENT_REMEDIATION_PUBKEY=${REMEDIATION_PUBLIC_KEY}"
if [ -f "${ENV_FILE}" ]; then
  LEGACY_PIN="$(grep '^KAWALOPS_AGENT_REMEDIATION_PUBKEY=' "${ENV_FILE}" || true)"
  if [ -n "${LEGACY_PIN}" ] && [ "${LEGACY_PIN}" != "${REMEDIATION_KEY_LINE}" ]; then
    echo "[ERROR] Pin remediasi lama berbeda. Rotasi key secara lokal sebelum melanjutkan." >&2
    exit 1
  fi
fi
if [ -L "${REMEDIATION_KEY_FILE}" ] ||
   { [ -e "${REMEDIATION_KEY_FILE}" ] &&
     { [ ! -f "${REMEDIATION_KEY_FILE}" ] || [ "$(cat "${REMEDIATION_KEY_FILE}")" != "${REMEDIATION_KEY_LINE}" ]; }; }; then
  echo "[ERROR] Pin remediasi sudah berbeda. Rotasi key secara lokal sebelum melanjutkan." >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] Jalankan installer sebagai root (sudo)." >&2
  exit 1
fi

for cmd in curl sha256sum openssl systemctl install mktemp runuser; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Utilitas sistem '${cmd}' tidak ditemukan." >&2
    exit 1
  fi
done

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-unknown}" in
    ubuntu|debian|rhel|rocky|almalinux|amzn) ;;
    *)
      echo "[WARN] Distribusi Linux '${ID:-unknown}' belum masuk daftar uji resmi (Ubuntu/Debian/RHEL/Rocky/Amazon Linux)." >&2
      ;;
  esac
fi

UNAME_ARCH="$(uname -m)"
case "${UNAME_ARCH}" in
  x86_64|amd64)
    TARGET_ARCH="x86_64-unknown-linux-musl"
    BINARY_URL="${BINARY_URL:-${X86_64_BINARY_URL}}"
    SHA256_URL="${SHA256_URL:-${X86_64_SHA256_URL}}"
    SIG_URL="${SIG_URL:-${X86_64_SIG_URL}}"
    ;;
  aarch64|arm64)
    TARGET_ARCH="aarch64-unknown-linux-musl"
    BINARY_URL="${BINARY_URL:-${AARCH64_BINARY_URL}}"
    SHA256_URL="${SHA256_URL:-${AARCH64_SHA256_URL}}"
    SIG_URL="${SIG_URL:-${AARCH64_SIG_URL}}"
    ;;
  *)
    echo "[ERROR] Arsitektur CPU '${UNAME_ARCH}' tidak didukung (hanya x86_64 dan aarch64)." >&2
    exit 1
    ;;
esac

for required_var in ORIGIN TENANT_ID BINARY_URL SHA256_URL SIG_URL PUBKEY_PEM; do
  if [ -z "${!required_var}" ]; then
    echo "[ERROR] Parameter wajib '${required_var}' belum diisi." >&2
    exit 1
  fi
done
if [ "${UPDATE}" -eq 1 ]; then
  if [ "${PREPARE_SSH}" -ne 0 ] || [ -n "${ENROLLMENT_TOKEN}" ] || [ -z "${EXPECTED_AGENT_ID}" ] ||
     [ ! -s "${STATE_DIR}/identity.json" ] || [ ! -f "${AGENT_BIN}" ] || [ -L "${AGENT_BIN}" ]; then
    echo "[ERROR] Update memerlukan agent terdaftar dan perintah yang dibuat dari detail server." >&2
    exit 1
  fi
elif [ -z "${ENROLLMENT_TOKEN}" ] || [ -e "${STATE_DIR}/identity.json" ]; then
  echo "[ERROR] Instalasi baru memerlukan token sekali pakai. Untuk agent terdaftar, gunakan perintah Update." >&2
  exit 1
fi

case "${ORIGIN}" in
  https://*) ;;
  *)
    echo "[ERROR] ORIGIN wajib menggunakan protokol HTTPS." >&2
    exit 1
    ;;
esac

for r2_url in "${BINARY_URL}" "${SHA256_URL}" "${SIG_URL}"; do
  case "${r2_url}" in
    https://*) ;;
    *)
      echo "[ERROR] Seluruh URL artefak R2 wajib menggunakan HTTPS." >&2
      exit 1
      ;;
  esac
done

TMP_DIR="$(mktemp -d -t kawalops-agent-install.XXXXXX)"
chmod 0700 "${TMP_DIR}"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[1/5] Mengunduh binary kawalops-agent (${TARGET_ARCH}), checksum SHA-256, dan signature Ed25519 dari Cloudflare R2..."
curl -fsSL --proto '=https' --tlsv1.2 "${BINARY_URL}" -o "${TMP_DIR}/kawalops-agent"
curl -fsSL --proto '=https' --tlsv1.2 "${SHA256_URL}" -o "${TMP_DIR}/kawalops-agent.sha256"
curl -fsSL --proto '=https' --tlsv1.2 "${SIG_URL}" -o "${TMP_DIR}/kawalops-agent.sig"
PUBKEY_PEM="${PUBKEY_PEM//\\n/$'\n'}"
printf '%s\n' "${PUBKEY_PEM}" > "${TMP_DIR}/release-ed25519.pub.pem"

echo "[2/5] Memverifikasi checksum SHA-256 dan tanda tangan digital Ed25519..."
EXPECTED_SHA="$(awk '{ print $1; exit }' "${TMP_DIR}/kawalops-agent.sha256")"
ACTUAL_SHA="$(sha256sum "${TMP_DIR}/kawalops-agent" | awk '{ print $1 }')"
if [ -z "${EXPECTED_SHA}" ] || [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
  echo "[ERROR] Verifikasi SHA-256 gagal! Eksekusi dibatalkan." >&2
  exit 1
fi

if ! openssl pkeyutl -verify -pubin -inkey "${TMP_DIR}/release-ed25519.pub.pem" \
  -rawin -in "${TMP_DIR}/kawalops-agent" -sigfile "${TMP_DIR}/kawalops-agent.sig" >/dev/null 2>&1; then
  echo "[ERROR] Verifikasi tanda tangan digital Ed25519 gagal! Binary tidak dipercaya." >&2
  exit 1
fi

prepare_origin() {
  if [ -z "${NGINX_ORIGIN}" ]; then
    return 0
  fi
  if ! "${AGENT_BIN}" --prepare-nginx-origin "${NGINX_ORIGIN}" "${NGINX_PORT}"; then
    echo "[INFO] Agent sudah siap. Persiapan origin Nginx belum selesai." >&2
  fi
}

ensure_remediation_pin() {
  PIN_CREATED=0
  if [ -e "${REMEDIATION_KEY_FILE}" ]; then
    return 0
  fi
  local key_tmp
  key_tmp="$(mktemp "${CONF_DIR}/.remediation-public.XXXXXX")"
  printf '%s\n' "${REMEDIATION_KEY_LINE}" > "${key_tmp}"
  chmod 0600 "${key_tmp}"
  if ! ln -T "${key_tmp}" "${REMEDIATION_KEY_FILE}"; then
    rm -f "${key_tmp}"
    echo "[ERROR] Pin remediasi berubah selama instalasi." >&2
    return 1
  fi
  rm -f "${key_tmp}"
  PIN_CREATED=1
}

wait_for_remediation_pin() {
  local attempt
  for attempt in $(seq 1 75); do
    if [ -s "${STATE_DIR}/identity.json" ] &&
       [ "$(runuser -u "${AGENT_USER}" -- cat "${STATE_DIR}/remediation-key-ready.json" 2>/dev/null || true)" = "\"${REMEDIATION_KEY_FINGERPRINT}\"" ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

replace_agent_binary() {
  local staged_bin
  staged_bin="$(mktemp "${AGENT_BIN}.new.XXXXXX")"
  if ! install -m 0755 -o root -g root "$1" "${staged_bin}" ||
     ! mv -fT "${staged_bin}" "${AGENT_BIN}"; then
    rm -f "${staged_bin}"
    return 1
  fi
}

prepare_ssh_profile() {
  [ "${PREPARE_SSH}" -eq 1 ] || return 0
  local tty_fd ssh_user ssh_port public_key local_key served_key fingerprint metadata
  public_key="/etc/ssh/ssh_host_ed25519_key.pub"
  if [ ! -f "${public_key}" ] || [ -L "${public_key}" ] ||
     [ "$(stat -c %u "${public_key}")" != 0 ]; then
    echo "[ERROR] Public host key Ed25519 OpenSSH yang dimiliki root belum tersedia." >&2
    return 1
  fi
  if ! exec {tty_fd}<>/dev/tty; then
    echo "[ERROR] Gunakan terminal server untuk mengonfirmasi akun dan port SSH." >&2
    return 1
  fi
  local default_user="${SUDO_USER:-}"
  if [ "${default_user}" = root ]; then default_user=""; fi
  printf 'Akun SSH yang sudah tersedia di server [%s]: ' "${default_user}" >&"${tty_fd}"
  IFS= read -r ssh_user <&"${tty_fd}"
  ssh_user="${ssh_user:-${default_user}}"
  printf 'Port SSH lokal [22]: ' >&"${tty_fd}"
  IFS= read -r ssh_port <&"${tty_fd}"
  ssh_port="${ssh_port:-22}"
  exec {tty_fd}>&-
  if [[ ! "${ssh_user}" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$ ]] ||
     ! getent passwd "${ssh_user}" >/dev/null ||
     [[ ! "${ssh_port}" =~ ^[1-9][0-9]{0,4}$ ]] || [ "${ssh_port}" -gt 65535 ]; then
    echo "[ERROR] Gunakan akun SSH lokal dan port yang valid." >&2
    return 1
  fi
  local_key="$(awk '$1 == "ssh-ed25519" { print $2; exit }' "${public_key}")"
  served_key="$(ssh-keyscan -T 3 -t ed25519 -p "${ssh_port}" 127.0.0.1 2>/dev/null |
      awk '$2 == "ssh-ed25519" { print $3 }' || true)"
  if [ -z "${local_key}" ] || [ "${local_key}" != "${served_key}" ]; then
    echo "[ERROR] Public host key Ed25519 tidak cocok dengan layanan OpenSSH di loopback pada port tersebut." >&2
    return 1
  fi
  fingerprint="$(ssh-keygen -E sha256 -lf "${public_key}" | awk 'NR == 1 { print $2 }')"
  if [[ ! "${fingerprint}" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]]; then
    echo "[ERROR] Format fingerprint host key SSH tidak valid." >&2
    return 1
  fi
  metadata="$(mktemp "${CONF_DIR}/.ssh-host.XXXXXX")"
  printf '{"username":"%s","port":%s,"host_key_fingerprint":"%s"}\n' "${ssh_user}" "${ssh_port}" "${fingerprint}" > "${metadata}"
  chown root:"${AGENT_USER}" "${metadata}"
  chmod 0640 "${metadata}"
  mv -fT "${metadata}" "${CONF_DIR}/ssh-host.json"
  echo "[OK] Fingerprint publik SSH siap dilaporkan lewat mTLS."
}

offer_local_execution() {
  local tty_fd answer
  if ! command -v nginx >/dev/null 2>&1 || ! systemctl is-active --quiet nginx.service ||
     ! { exec {tty_fd}<>/dev/tty; } 2>/dev/null; then
    return 0
  fi
  printf 'Izinkan playbook lokal Nginx? Agent tetap Read Only di dashboard sampai Execute disetujui. Ketik ya: ' >&"${tty_fd}"
  IFS= read -r answer <&"${tty_fd}" || answer=""
  exec {tty_fd}>&-
  [ "${answer}" = ya ] || return 0

  local validation="/etc/systemd/system/kawalops-nginx-validate.service"
  local policy="/etc/polkit-1/rules.d/50-kawalops-nginx-remediation.rules"
  local managed="/etc/nginx/kawalops-managed"
  local dropin="${SERVICE_FILE}.d/60-kawalops-local-execution.conf"
  local source destination previous_mode="" created_dir=0
  local -a installed=()
  "${AGENT_BIN}" --installer-template nginx-validate > "${TMP_DIR}/nginx-validate.service"
  "${AGENT_BIN}" --installer-template nginx-polkit > "${TMP_DIR}/nginx-polkit.rules"
  printf '[Service]\nExecStart=\nExecStart=/usr/local/bin/kawalops-agent --mode=remediate-allowlisted\nReadWritePaths=/etc/nginx/kawalops-managed\n' > "${TMP_DIR}/nginx-execution.conf"
  if [ ! -d /etc/polkit-1/rules.d ]; then
    echo "[ERROR] Polkit tidak tersedia. Agent tetap dalam mode lokal readonly." >&2
    return 1
  fi
  local -a sources=("${TMP_DIR}/nginx-validate.service" "${TMP_DIR}/nginx-polkit.rules" "${TMP_DIR}/nginx-execution.conf")
  local -a destinations=("${validation}" "${policy}" "${dropin}")
  local i
  for i in 0 1 2; do
    source="${sources[i]}"
    destination="${destinations[i]}"
    if [ -L "${destination}" ] ||
       { [ -e "${destination}" ] && { [ ! -f "${destination}" ] || ! cmp -s "${source}" "${destination}"; }; }; then
      echo "[ERROR] Konfigurasi lokal berbeda di ${destination}. Gunakan runbook untuk opt-in." >&2
      return 1
    fi
  done
  if [ -L "${managed}" ] || { [ -e "${managed}" ] && [ ! -d "${managed}" ]; }; then
    echo "[ERROR] Direktori snippet Nginx lokal tidak valid." >&2
    return 1
  fi
  if [ -d "${managed}" ]; then
    if [ "$(stat -c %u:%G "${managed}")" != "0:${AGENT_USER}" ]; then
      echo "[ERROR] Direktori snippet harus dimiliki root:${AGENT_USER}." >&2
      return 1
    fi
    previous_mode="$(stat -c %a "${managed}")"
  else
    install -d -m 0750 -o root -g "${AGENT_USER}" "${managed}"
    created_dir=1
  fi
  install -d -m 0755 -o root -g root "${SERVICE_FILE}.d"
  local completed=1
  for i in 0 1 2; do
    destination="${destinations[i]}"
    if [ ! -e "${destination}" ]; then
      installed+=("${destination}")
      if ! install -m 0644 -o root -g root "${sources[i]}" "${destination}"; then
        completed=0
        break
      fi
    fi
  done
  if [ "${completed}" -eq 1 ] && chmod 0770 "${managed}" &&
     systemctl daemon-reload && systemctl restart kawalops-agent.service; then
    echo "[OK] Izin lokal tersedia. Gunakan toggle Execute di dashboard jika paket memenuhi syarat."
    return 0
  fi
  for destination in "${installed[@]}"; do rm -f "${destination}"; done
  if [ "${created_dir}" -eq 1 ]; then
    rmdir "${managed}" || true
  else
    chmod "${previous_mode}" "${managed}"
  fi
  systemctl daemon-reload
  systemctl restart kawalops-agent.service
  echo "[ERROR] Izin tambahan dibatalkan setelah konfigurasi gagal." >&2
  return 1
}

setup_managed_ssh() {
  [ "${PREPARE_MANAGED_SSH}" -eq 1 ] || return 0
  if "${AGENT_BIN}" --installer-template managed-ssh-install > "${TMP_DIR}/managed-ssh-install.sh" &&
     source "${TMP_DIR}/managed-ssh-install.sh" && offer_managed_ssh; then
    prepare_managed_ssh_prompt || echo '[INFO] SSH terkelola siap. Prompt bawaan belum dapat dipasang.' >&2
    return 0
  fi
  echo '[INFO] Agent aktif. Izin SSH terkelola belum terpasang.' >&2
}

offer_local_retirement() {
  local unit=/etc/systemd/system/kawalops-agent-retirement.service
  local policy=/etc/polkit-1/rules.d/51-kawalops-agent-retirement.rules
  local manifest="${CONF_DIR}/retirement-service.sha256"
  if [ ! -d /etc/polkit-1/rules.d ] || [ ! -f "${SERVICE_FILE}" ] || [ -L "${SERVICE_FILE}" ] ||
     ! { exec {retirement_tty}<>/dev/tty; } 2>/dev/null; then
    return 1
  fi
  if [ -e "${manifest}" ] || [ -L "${manifest}" ] || [ -e "${unit}" ] || [ -L "${unit}" ] ||
     [ -e "${policy}" ] || [ -L "${policy}" ]; then
    exec {retirement_tty}>&-
    [ -f "${manifest}" ] && [ ! -L "${manifest}" ] &&
      [ -f "${unit}" ] && [ ! -L "${unit}" ] &&
      [ -f "${policy}" ] && [ ! -L "${policy}" ] &&
      cmp -s "${unit}" <("${AGENT_BIN}" --installer-template retirement-unit) &&
      cmp -s "${policy}" <("${AGENT_BIN}" --installer-template retirement-polkit) &&
      [ "$(cat "${manifest}")" = "$(sha256sum "${SERVICE_FILE}" | cut -d ' ' -f 1)" ]
    return $?
  fi
  printf 'Izinkan uninstall agent dari dashboard dengan MFA? Ketik ya: ' >&"${retirement_tty}"
  local local_consent
  IFS= read -r local_consent <&"${retirement_tty}" || local_consent=
  exec {retirement_tty}>&-
  [ "${local_consent}" = ya ] || return 1
  if ! grep -Fxq "User=${AGENT_USER}" "${SERVICE_FILE}" ||
     ! grep -Eq '^ExecStart=/usr/local/bin/kawalops-agent --mode=(readonly|remediate-allowlisted)$' "${SERVICE_FILE}"; then
    echo '[INFO] Unit agent disesuaikan secara lokal. Uninstall dari dashboard belum diaktifkan.' >&2
    return 1
  fi
  if "${AGENT_BIN}" --installer-template retirement-unit > "${TMP_DIR}/retirement-unit" &&
     "${AGENT_BIN}" --installer-template retirement-polkit > "${TMP_DIR}/retirement-policy" &&
     sha256sum "${SERVICE_FILE}" | cut -d ' ' -f 1 > "${TMP_DIR}/retirement-service.sha256"; then
    local -a sources=("${TMP_DIR}/retirement-unit" "${TMP_DIR}/retirement-policy" "${TMP_DIR}/retirement-service.sha256")
    local -a paths=("${unit}" "${policy}" "${manifest}")
    local -a installed=()
    local index destination
    for index in "${!paths[@]}"; do
      destination="${paths[${index}]}"
      if (set -C; umask 0022; cat "${sources[${index}]}" > "${destination}"); then
        installed+=("${destination}")
      else
        break
      fi
    done
    if [ "${#installed[@]}" -eq "${#paths[@]}" ] && systemctl daemon-reload; then
      echo '[OK] Backend dapat meminta uninstall setelah heartbeat berikutnya.'
      return 0
    fi
    for destination in "${installed[@]}"; do rm -f -- "${destination}"; done
    systemctl daemon-reload || true
  fi
  echo '[INFO] Izin uninstall belum terpasang. Cabut akses dari dashboard dan bersihkan VPS secara lokal bila diperlukan.' >&2
  return 1
}

configure_optional_access() {
  if offer_local_retirement; then
    setup_managed_ssh
  elif [ "${PREPARE_MANAGED_SSH}" -eq 1 ]; then
    echo '[INFO] SSH terkelola belum diaktifkan. Izin uninstall lokal dengan MFA diperlukan.' >&2
  fi
}

if [ "${UPDATE}" -eq 1 ]; then
  chmod 0755 "${TMP_DIR}/kawalops-agent"
  "${TMP_DIR}/kawalops-agent" --check-local-identity "${TENANT_ID}" "${EXPECTED_AGENT_ID}"
  cp -p "${AGENT_BIN}" "${TMP_DIR}/previous-agent"
  ensure_remediation_pin
  # Older units lack the pin EnvironmentFile. Add it without replacing the unit
  # or editing local ExecStart, service hardening, or mTLS configuration.
  dropin_dir="${SERVICE_FILE}.d"
  dropin_file="${dropin_dir}/40-kawalops-remediation-key.conf"
  DROPIN_CREATED=0
  if ! systemctl show --property=EnvironmentFiles --value kawalops-agent.service |
       grep -Fq "${REMEDIATION_KEY_FILE}"; then
    install -d -m 0755 -o root -g root "${dropin_dir}"
    if [ -e "${dropin_file}" ] || [ -L "${dropin_file}" ]; then
      echo "[ERROR] Drop-in public key sudah ada dengan konfigurasi berbeda." >&2
      exit 1
    fi
    (
      set -C
      printf '[Service]\nEnvironmentFile=%s\n' "${REMEDIATION_KEY_FILE}" > "${dropin_file}"
    )
    chmod 0644 "${dropin_file}"
    DROPIN_CREATED=1
  fi
  rm -f "${STATE_DIR}/remediation-key-ready.json"
  if replace_agent_binary "${TMP_DIR}/kawalops-agent" &&
     systemctl daemon-reload && systemctl restart kawalops-agent.service &&
     wait_for_remediation_pin; then
    echo "[OK] Agent diperbarui. Identitas mTLS dan mode lokal dipertahankan."
    configure_optional_access
    prepare_origin
    exit 0
  fi
  if [ "${DROPIN_CREATED}" -eq 1 ]; then rm -f "${dropin_file}"; fi
  if [ "${PIN_CREATED}" -eq 1 ]; then rm -f "${REMEDIATION_KEY_FILE}"; fi
  if replace_agent_binary "${TMP_DIR}/previous-agent" &&
     systemctl daemon-reload && systemctl restart kawalops-agent.service; then
    echo "[ERROR] Update tidak terkonfirmasi. Agent sebelumnya dipasang kembali." >&2
  else
    echo "[ERROR] Pemulihan agent belum terverifikasi. Periksa kawalops-agent.service." >&2
  fi
  exit 1
fi

echo "[3/5] Menyiapkan akun sistem non-root dan direktori state privat..."
if ! id -u "${AGENT_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${AGENT_USER}"
fi

install -d -m 0700 -o "${AGENT_USER}" -g "${AGENT_USER}" "${STATE_DIR}"
install -d -m 0750 -o root -g "${AGENT_USER}" "${CONF_DIR}"
prepare_ssh_profile
ensure_remediation_pin
replace_agent_binary "${TMP_DIR}/kawalops-agent"

umask 0077
cat > "${ENV_FILE}" <<EOF
KAWALOPS_AGENT_ORIGIN=${ORIGIN}
KAWALOPS_AGENT_TENANT_ID=${TENANT_ID}
KAWALOPS_AGENT_ENROLLMENT_TOKEN=${ENROLLMENT_TOKEN}
KAWALOPS_AGENT_HEARTBEAT_SECONDS=30
KAWALOPS_AGENT_AUDIT_INTERVAL_SECONDS=300
EOF
chown root:"${AGENT_USER}" "${ENV_FILE}"
chmod 0640 "${ENV_FILE}"

echo "[4/5] Memasang systemd unit kawalops-agent.service (--mode=readonly)..."
cat > "${SERVICE_FILE}" <<'EOF'
[Unit]
Description=KawalOps Server Security Agent (Read-Only Telemetry & Auditing)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=kawalops-agent
Group=kawalops-agent
EnvironmentFile=/etc/kawalops-agent/agent.env
EnvironmentFile=/etc/kawalops-agent/remediation-public.env
ExecStart=/usr/local/bin/kawalops-agent --mode=readonly
Restart=always
RestartSec=10
MemoryAccounting=true
MemoryHigh=24M
MemoryMax=30M
CPUAccounting=true
CPUQuota=15%
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_DAC_READ_SEARCH
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/kawalops-agent
RestrictSUIDSGID=true
LockPersonality=true
UMask=0077
StandardOutput=journal
StandardError=journal
SyslogIdentifier=kawalops-agent

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${SERVICE_FILE}"

echo "[5/5] Mengaktifkan layanan dan memverifikasi enrollment mTLS..."
systemctl daemon-reload
systemctl enable kawalops-agent.service
rm -f "${STATE_DIR}/remediation-key-ready.json"
systemctl restart kawalops-agent.service

if wait_for_remediation_pin; then
  # Hapus token enrollment sekali pakai dari berkas env setelah sertifikat mTLS terpasang.
  sed -i '/^KAWALOPS_AGENT_ENROLLMENT_TOKEN=/d' "${ENV_FILE}"
  echo "[OK] Agent readonly, enrollment mTLS, dan fingerprint remediasi dikonfirmasi backend."
  prepare_origin
  if [ "${PREPARE_SSH}" -eq 1 ]; then offer_local_execution; fi
  configure_optional_access
  exit 0
else
  echo "[ERROR] Enrollment dan fingerprint remediasi belum dikonfirmasi. Periksa: journalctl -u kawalops-agent -n 50" >&2
  exit 1
fi
