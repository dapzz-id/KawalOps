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
  if [ -n "${ENROLLMENT_TOKEN}" ] || [ -z "${EXPECTED_AGENT_ID}" ] ||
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
    return 1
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
else
  echo "[ERROR] Enrollment dan fingerprint remediasi belum dikonfirmasi. Periksa: journalctl -u kawalops-agent -n 50" >&2
  exit 1
fi
