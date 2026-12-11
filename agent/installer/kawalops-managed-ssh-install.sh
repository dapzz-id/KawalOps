# Sourced by the signed KawalOps installer after enrollment.
offer_managed_ssh() (
  local tty_fd username port confirmation passwd_uid tenant agent
  local key_path=/etc/ssh/ssh_host_ed25519_key.pub
  local trust=/etc/ssh/kawalops-ssh-authorized-ca
  local profile=/etc/ssh/kawalops-managed-ssh-profile.json
  local config=/etc/ssh/kawalops-issuer.json
  local dropin=/etc/ssh/sshd_config.d/00-kawalops-managed-ssh.conf
  local socket=/etc/systemd/system/kawalops-ssh-issuer.socket
  local unit=/etc/systemd/system/kawalops-ssh-issuer@.service
  local state=/var/lib/kawalops-ssh-issuer
  local manifest=/etc/ssh/kawalops-managed-ssh-manifest
  local stage file local_key served_key host_fp ca_fp issuer_uid
  local issuer_user=kawalops-ssh-issuer
  local -a installed=()
  local manifest_temp=""
  local wrote_account=0 wrote_state=0 keep=0 login_uid=-
  local default_username=kawalops authorized_keys
  local login_account_comment="KawalOps managed SSH account"
  umask 077
  if [ -f "${profile}" ] && [ ! -L "${profile}" ] && systemctl is-active --quiet kawalops-ssh-issuer.socket; then
    if [ ! -f "${manifest}" ]; then
      echo '[INFO] Penerbit SSH lama masih aktif. Cleanup host mungkin perlu dikerjakan manual.' >&2
      return 0
    fi
    echo '[OK] Penerbit SSH KawalOps sudah aktif.'
    return 0
  fi
  if ! systemctl is-active --quiet ssh.service ||
     [ ! -d /etc/ssh/sshd_config.d ] || [ -L /etc/ssh/sshd_config.d ] ||
     [ ! -f "${key_path}" ] || [ -L "${key_path}" ] ||
     [ "$(stat -c %u "${key_path}")" != 0 ] || [ ! -x /usr/sbin/sshd ]; then
    echo '[INFO] SSH terkelola memerlukan OpenSSH yang aktif melalui ssh.service.' >&2
    return 1
  fi
  for file in "${trust}" "${profile}" "${config}" "${dropin}" "${socket}" "${unit}" "${state}" "${manifest}"; do
    if [ -e "${file}" ] || [ -L "${file}" ]; then
      echo '[INFO] Komponen SSH terkelola sudah ada. Periksa instalasi sebelumnya secara lokal.' >&2
      return 1
    fi
  done
  if getent passwd "${issuer_user}" >/dev/null || getent group "${issuer_user}" >/dev/null; then
    echo '[INFO] Akun penerbit SSH sudah ada. Periksa konfigurasi host.' >&2
    return 1
  fi
  exec {tty_fd}<>/dev/tty || return 1
  username="${default_username}"
  port=22
  passwd_uid="$(id -u "${username}" 2>/dev/null || true)"
  if [ -z "${passwd_uid}" ] && getent group "${username}" >/dev/null; then
    echo '[INFO] Grup kawalops sudah ada tanpa akun kawalops. Konfigurasi SSH dipertahankan.' >&2
    return 1
  fi
  if [ "${passwd_uid}" = 0 ]; then
    echo '[INFO] Akun kawalops harus non-root. Konfigurasi SSH dipertahankan.' >&2
    return 1
  fi
  printf 'Siapkan SSH terkelola KawalOps untuk akun "%s" pada port %s? Ketik ya: ' "${username}" "${port}" >&"${tty_fd}"
  IFS= read -r confirmation <&"${tty_fd}" || return 1
  exec {tty_fd}>&-
  [ "${confirmation}" = ya ] || return 1

  read -r tenant agent < <("${AGENT_BIN}" --managed-ssh-identity) || return 1
  [[ "${tenant}" == "${TENANT_ID}" && "${agent}" =~ ^[0-9a-f-]{36}$ ]] || return 1
  local_key="$(awk '$1 == "ssh-ed25519" { print $2; exit }' "${key_path}")"
  served_key="$(ssh-keyscan -T 3 -t ed25519 -p "${port}" 127.0.0.1 2>/dev/null |
      awk '$2 == "ssh-ed25519" { print $3 }' || true)"
  [[ "${local_key}" =~ ^[A-Za-z0-9+/=]+$ ]] && [ "${local_key}" = "${served_key}" ] || return 1
  host_fp="$(ssh-keygen -E sha256 -lf "${key_path}" | awk 'NR == 1 { print $2 }')"
  [[ "${host_fp}" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || return 1
  stage="$(mktemp -d "${TMP_DIR}/kawalops-ssh.XXXXXX")" || return 1
  # Only remove components this invocation installed. Preserve the existing SSH keys and files.
  rollback_managed_ssh() {
    [ -z "${manifest_temp}" ] || rm -f -- "${manifest_temp}"
    [ "${keep}" -eq 0 ] || return
    [ "${#installed[@]}" -ne 0 ] || [ "${wrote_account}" -ne 0 ] || [ "${login_uid}" != - ] || return
    if [ -e "${socket}" ] && [ "${#installed[@]}" -ne 0 ]; then
      systemctl disable --now kawalops-ssh-issuer.socket >/dev/null 2>&1 || true
    fi
    for file in "${installed[@]}"; do rm -f -- "${file}"; done
    if [ "${wrote_state}" -eq 1 ]; then
      rm -f -- "${state}/kawalops-ca"
      rmdir -- "${state}" 2>/dev/null || true
    fi
    if [ "${wrote_account}" -eq 1 ]; then userdel "${issuer_user}" >/dev/null 2>&1 || true; fi
    if [ "${login_uid}" != - ]; then userdel "${default_username}" >/dev/null 2>&1 || true; fi
    systemctl daemon-reload || true
    /usr/sbin/sshd -t && systemctl reload ssh.service
  }
  trap rollback_managed_ssh EXIT
  authorized_keys=".ssh/authorized_keys .ssh/authorized_keys2 ${trust}"
  if [ -z "${passwd_uid}" ]; then
    useradd --user-group --no-create-home --home-dir / --shell /bin/sh \
      --comment "${login_account_comment}" "${default_username}" || return 1
    login_uid="$(id -u "${default_username}")" || { userdel "${default_username}"; return 1; }
    authorized_keys="${trust}"
  fi
  local target_context="user=${username},host=localhost,addr=127.0.0.1"
  local root_context="user=root,host=localhost,addr=127.0.0.1"
  /usr/sbin/sshd -t &&
    /usr/sbin/sshd -T -C "${target_context}" > "${stage}/selected-before" &&
    /usr/sbin/sshd -T -C "${root_context}" > "${stage}/root-before" || return 1
  grep -Fxq 'authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2' "${stage}/selected-before" || {
    echo '[INFO] OpenSSH memakai lokasi authorized_keys khusus. Tidak ada perubahan yang diterapkan.' >&2
    return 1
  }
  ssh-keygen -q -t ed25519 -N '' -C kawalops-managed-ssh-ca -f "${stage}/kawalops-ca" || return 1
  ca_fp="$(ssh-keygen -E sha256 -lf "${stage}/kawalops-ca.pub" | awk 'NR == 1 { print $2 }')"
  [[ "${ca_fp}" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || return 1
  printf 'restrict,pty,cert-authority,principals="%s" %s\n' "${username}" "$(cat "${stage}/kawalops-ca.pub")" > "${stage}/trust"
  printf 'Match User %s\n    AuthorizedKeysFile %s\n' "${username}" "${authorized_keys}" > "${stage}/dropin"
  printf '{"tenant_id":"%s","agent_id":"%s","username":"%s","control_plane_public_key":"%s"}\n'     "${tenant}" "${agent}" "${username}" "${REMEDIATION_PUBLIC_KEY}" > "${stage}/config"
  printf '{"username":"%s","port":%s,"host_public_key":"ssh-ed25519 %s","host_key_fingerprint":"%s","ca_fingerprint":"%s"}\n'     "${username}" "${port}" "${local_key}" "${host_fp}" "${ca_fp}" > "${stage}/profile"
  "${AGENT_BIN}" --installer-template managed-ssh-socket > "${stage}/socket" &&
    "${AGENT_BIN}" --installer-template managed-ssh-service > "${stage}/unit" || return 1
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "${issuer_user}" || return 1
  wrote_account=1
  mkdir -m 0700 -- "${state}" || return 1
  wrote_state=1
  chown "${issuer_user}:${issuer_user}" "${state}" &&
    install -m 0400 -o "${issuer_user}" -g "${issuer_user}" "${stage}/kawalops-ca" "${state}/kawalops-ca" || return 1
  local -a sources=(trust config profile dropin socket unit)
  local -a files=("${trust}" "${config}" "${profile}" "${dropin}" "${socket}" "${unit}")
  local index
  for index in "${!files[@]}"; do
    file="${files[${index}]}"
    (set -C; umask 022; cat "${stage}/${sources[${index}]}" > "${file}") || return 1
    installed+=("${file}")
  done
  sed "s|^authorizedkeysfile .*|authorizedkeysfile ${authorized_keys}|"     "${stage}/selected-before" > "${stage}/selected-expected"
  /usr/sbin/sshd -t &&
    /usr/sbin/sshd -T -C "${target_context}" > "${stage}/selected-after" &&
    /usr/sbin/sshd -T -C "${root_context}" > "${stage}/root-after" &&
    cmp -s "${stage}/selected-expected" "${stage}/selected-after" &&
    cmp -s "${stage}/root-before" "${stage}/root-after" &&
    systemctl daemon-reload &&
    systemctl enable --now kawalops-ssh-issuer.socket &&
    systemctl reload ssh.service || return 1
  issuer_uid="$(id -u "${issuer_user}")" || return 1
  manifest_temp="$(mktemp /etc/ssh/.kawalops-ssh-manifest.XXXXXX)" || return 1
  {
    printf 'v2\n%s\n' "${issuer_uid}"
    sha256sum "${trust}" "${profile}" "${config}" "${dropin}" "${socket}" "${unit}" | awk '{print $1}' || return 1
    printf '%s\n' "${login_uid}"
  } > "${manifest_temp}" || return 1
  ln -T -- "${manifest_temp}" "${manifest}" || return 1
  installed+=("${manifest}")
  keep=1
  echo '[OK] Penerbit SSH lokal terpasang. Tunggu heartbeat agent.'
)

# Apply on both enrollment and update, only for the login account owned by KawalOps.
prepare_managed_ssh_prompt() (
  local manifest=/etc/ssh/kawalops-managed-ssh-manifest
  local prompt=/etc/ssh/kawalops-shell-prompt.sh
  local dropin=/etc/ssh/sshd_config.d/01-kawalops-ssh-prompt.conf
  local account uid comment home shell stage index file
  local target_context="user=kawalops,host=localhost,addr=127.0.0.1"
  local root_context="user=root,host=localhost,addr=127.0.0.1"
  local -a identity=() paths=("${prompt}" "${dropin}") templates=(managed-ssh-prompt-script managed-ssh-prompt-conf)
  local -a created=()
  local env_line="setenv ENV=${prompt}"

  [ -f "${manifest}" ] && [ ! -L "${manifest}" ] &&
    [ "$(stat -c '%u:%a' "${manifest}")" = 0:600 ] || return 0
  mapfile -t identity < "${manifest}" || return 1
  [[ "${#identity[@]}" -eq 9 && "${identity[0]}" == v2 && "${identity[8]}" =~ ^[1-9][0-9]*$ ]] || return 0
  IFS=: read -r account _ uid _ comment home shell < <(getent passwd kawalops) || return 1
  [[ "${account}" == kawalops && "${uid}" == "${identity[8]}" &&
     "${comment}" == 'KawalOps managed SSH account' && "${home}" == / && "${shell}" == /bin/sh ]] || return 0
  [ ! -L /etc/ssh/sshd_config.d ] && [ "$(stat -c '%u:%a' /etc/ssh/sshd_config.d)" = 0:755 ] || return 1

  stage="$(mktemp -d "${TMP_DIR}/kawalops-ssh-prompt.XXXXXX")" || return 1
  for index in "${!paths[@]}"; do
    file="${paths[index]}"
    "${AGENT_BIN}" --installer-template "${templates[index]}" > "${stage}/${index}" || return 1
    if [ -e "${file}" ] || [ -L "${file}" ]; then
      [ -f "${file}" ] && [ ! -L "${file}" ] &&
        [ "$(stat -c '%u:%a' "${file}")" = 0:644 ] &&
        cmp -s "${file}" "${stage}/${index}" || return 1
    fi
  done
  /usr/sbin/sshd -t &&
    /usr/sbin/sshd -T -C "${target_context}" > "${stage}/selected-before" &&
    /usr/sbin/sshd -T -C "${root_context}" > "${stage}/root-before" || return 1
  if [ -f "${prompt}" ] && [ -f "${dropin}" ]; then
    grep -Fxq "${env_line}" "${stage}/selected-before"
    return $?
  fi
  if [ ! -f "${dropin}" ] && grep -Eq '^setenv (.*[[:space:]])?ENV=' "${stage}/selected-before"; then
    return 1
  fi

  rollback_managed_ssh_prompt() {
    if [ "${#created[@]}" -gt 0 ]; then
      rm -f -- "${created[@]}"
      /usr/sbin/sshd -t && systemctl reload ssh.service
    fi
  }
  trap rollback_managed_ssh_prompt EXIT
  for index in "${!paths[@]}"; do
    file="${paths[index]}"
    if [ ! -f "${file}" ]; then
      (set -C; umask 022; cat "${stage}/${index}" > "${file}") || return 1
      created+=("${file}")
    fi
  done
  /usr/sbin/sshd -t &&
    /usr/sbin/sshd -T -C "${target_context}" > "${stage}/selected-after" &&
    /usr/sbin/sshd -T -C "${root_context}" > "${stage}/root-after" &&
    grep -Fxq "${env_line}" "${stage}/selected-after" &&
    diff -q <(grep -Fxv "${env_line}" "${stage}/selected-before") \
      <(grep -Fxv "${env_line}" "${stage}/selected-after") >/dev/null &&
    cmp -s "${stage}/root-before" "${stage}/root-after" &&
    systemctl reload ssh.service || return 1
  trap - EXIT
  echo '[OK] Prompt shell SSH KawalOps siap.'
)
