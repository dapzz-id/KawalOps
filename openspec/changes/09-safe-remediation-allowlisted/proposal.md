# Proposal

## Why

Sesuai PRD Bagian 5.2, 5.8, 6, dan 9 (Fase 2), organisasi pada paket berbayar (`Standar` ke atas) membutuhkan kapabilitas **Safe 1-Click Agent Remediation** untuk menutup kerentanan paket OS, konfigurasi SSH, security headers Nginx, serta aturan firewall secara cepat tanpa mengorbankan integritas host klien. Mengingat risiko *supply-chain attack* dan RCE bila agent mengizinkan skrip bebas dari cloud, fitur ini harus dibangun ketat berbasis **opt-in lokal (`--mode=remediate-allowlisted`)**, *hardcoded allowlisted playbooks* bertanda tangan kriptografis Ed25519, persetujuan *Pessimistic Confirmation* + MFA, snapshot + validasi dry-run, dan *automatic rollback*.

## What Changes

- Menambahkan dukungan mode CLI opt-in lokal `--mode=remediate-allowlisted` pada `kawalops-agent` (`agent/`):
  - Default instalasi dan startup biner tetap ketat `--mode=readonly`; agent melaporkan kapabilitas mode aktif melalui metadata heartbeat mTLS.
  - Mode remediasi **dilarang** diaktifkan dari Control Plane cloud dan hanya dapat diaktifkan secara lokal di host klien melalui argumen/konfigurasi systemd host.
- Mengimplementasikan **Hardcoded Allowlisted Playbooks** yang terkompilasi statis di `backend/` & `agent/` — melarang mutlak upload skrip bebas, `sh -c`, atau *arbitrary remote shell (RCE)*:
  1. `pkg.upgrade`: memperbarui paket OS spesifik via `apt-get install --only-upgrade` / `dnf upgrade` dengan validasi nama paket ketat tanpa metakarakter shell.
  2. `ssh.harden`: menulis drop-in terisolasi `/etc/ssh/sshd_config.d/99-kawalops.conf` disertai uji sintaks wajib `sshd -t`.
  3. `nginx.headers`: menulis snippet security headers terisolasi disertai uji sintaks wajib `nginx -t`.
  4. `firewall.rule`: menutup port rentan via `ufw`/`firewall-cmd` dengan pengaman **anti-lockout** terhadap port SSH aktif.
  5. `service.restart`: me-restart layanan yang masuk daftar putih (`ssh`, `sshd`, `nginx`).
- Membangun alur **Human-in-the-Loop (HITL) Pessimistic Confirmation + MFA Verification** serta pencatatan `remediation_jobs` (RLS `kawalops_app` `NOBYPASSRLS`) di Backend Rust:
  - Penegakan kuota melalui `SubscriptionQuotaGuard` (`Trial` & `Lite` dikunci baca-saja, `Standar` maks. 10 aksi/bulan, `Plus`/`Pro`/`Ultra` unlimited; menyiapkan metadata kait untuk *2-Person Approval* Fase 3).
  - Izin RBAC eksplisit `remediation.execute` pada `control_plane_rbac.json` (`owner`, `admin`, dan `devops` sesuai kebijakan RBAC) disertai verifikasi kode TOTP MFA segar sebelum payload perintah ditandatangani secara kriptografis dengan **Ed25519**.
  - Pengambilan instruksi bertanda tangan oleh `kawalops-agent` melalui komunikasi *outbound-only* mTLS (tanpa membuka port inbound pada server klien).
- Mengimplementasikan eksekutor aman di `kawalops-agent`: verifikasi tanda tangan Ed25519 + nonce anti-replay + TTL kedaluwarsa, pengambilan snapshot konfigurasi (`before_state`), validasi *dry-run*, eksekusi terparameterisasi `Command::arg(...)`, *post-change healthcheck*, dan **auto-rollback** saat validasi/healthcheck gagal, serta pencatatan `before_state` & `after_state` (tersensor DLP) ke `audit_logs`.

## Capabilities

### New Capabilities
- `allowlisted-agent-remediation`: Mode opt-in lokal `--mode=remediate-allowlisted`, katalog hardcoded playbooks bertanda tangan Ed25519 tanpa RCE, HITL Pessimistic + MFA + RBAC + kuota, serta snapshot & auto-rollback dengan pencatatan audit state.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):**
  - `backend/database/migrations/`: tabel `remediation_jobs` (RLS `kawalops_app`, nonce, Ed25519 signature, `before_state`, `after_state`, `rollback_performed`, `status`) + pembaruan kolom kapabilitas `server_agents`.
  - `backend/database/seeders/control_plane_rbac.json`: penambahan izin `remediation.read` dan `remediation.execute`.
  - `backend/src/config/` & `backend/src/app/{models,services,http/{controllers,requests}}/`: `RemediationCatalogService`, `RemediationController`, rute `/api/v1/remediations*`, serta pengiriman tugas pada `agent_controller.rs` (mTLS).
  - `agent/src/`: argumen `--mode=remediate-allowlisted`, `Ed25519` verifier untuk payload playbook, modul `remediation/{mod,playbooks,snapshot,rollback}.rs` tanpa `sh -c`, serta tetap tunduk pada `SafeFsReader` hardcoded deny-list.
- **Batas Cakupan (Zero Scope Creep):** Tidak mengimplementasikan workflow persetujuan penuh *2-Person Approval* (`Pro`/`Ultra`) maupun *Custom Allowlist Review* (dijadwalkan di Fase 3); tidak mengubah tampilan UI Web/Mobile (berada di Change `10`).
