# Design

## Context

Mengizinkan server cloud mengirim perintah perbaikan ke agent produksi membuka permukaan ancaman *Remote Code Execution (RCE)* paling berbahaya apabila tidak dibatasi di tingkat arsitektur biner, transport, dan otorisasi. Change `09` mempertahankan seluruh jaminan keamanan Change `03` (komunikasi *outbound-only* mTLS, biner statis non-root/kapabilitas minimal, dan `SafeFsReader` deny-list file sensitif seperti `/etc/shadow`, `.ssh`, `.env`, keys, DB data) sambil menambahkan jalur perbaikan yang terkompilasi tertutup dan dapat dibatalkan otomatis.

## Goals / Non-Goals

**Goals:**
- Menolak 100% eksekusi skrip bebas, perintah shell (`sh -c`, pipe, subshell), maupun aktivasi mode remediasi dari cloud.
- Menjaga arsitektur *outbound-only*: agent mengambil instruksi tertanda tangan melalui respons polling/heartbeat mTLS tanpa pernah membuka listening socket di server klien.
- Memastikan setiap perubahan memiliki `before_state`, validasi sintaks/anti-lockout sebelum diterapkan, `after_state`, dan auto-rollback otomatis saat healthcheck gagal.
- Memisahkan otorisasi RBAC + MFA + kuota `SubscriptionQuotaGuard` secara ketat sebelum perintah diterbitkan.

**Non-Goals:**
- Tidak menyediakan terminal interaktif remote shell atau uploader file playbook dari browser.
- Tidak mencabut keharusan verifikasi TOTP MFA saat operator menyetujui aksi remediasi.

## Decisions

1. **Opt-In Lokal Mutlak (`--mode=readonly` Default) & Verifikasi Kapabilitas pada Heartbeat:**
   - *Keputusan:* `install-kawalops-agent.sh` dan `kawalops-agent.service` tetap menginstal agent dengan `--mode=readonly`. Untuk memakai fitur remediasi, administrator server klien harus secara fisik/lokal mengubah flag systemd/CLI host menjadi `--mode=remediate-allowlisted`. Agent mengirim boolean `remediation_enabled` dalam payload heartbeat mTLS. Jika `remediation_enabled == false`, Backend Rust menolak pembuatan `remediation_jobs` dengan `409 Conflict` (`agent_readonly_mode`), dan biner agent sendiri tetap memblokir eksekutor playbook bila flag runtime-nya `readonly`.
   - *Alasan:* Menegakkan kontrol penuh pemilik infrastruktur (*zero silent escalation from cloud*).
2. **Hardcoded Allowlisted Playbooks + Payload Signed Ed25519 + Zero Shell Invocation:**
   - *Keputusan:* Daftar playbook (`pkg.upgrade`, `ssh.harden`, `nginx.headers`, `firewall.rule`, `service.restart`) dan skema parameternya dikompilasi statis sebagai enum Rust bertipe ketat (`PlaybookSpec`) di kedua sisi (`backend/` dan `agent/`). Backend Rust menandatangani JSON kanonis `{ job_id, agent_id, tenant_id, playbook_id, params, nonce, expires_at }` menggunakan kunci privat **Ed25519**, sementara `agent/` memverifikasi tanda tangan dengan kunci publik tersemat di biner dan mengecek bahwa `nonce` belum pernah dieksekusi & `expires_at > now()`. Setiap pemanggilan utilitas OS (`apt-get`, `dnf`, `sshd`, `nginx`, `ufw`, `firewall-cmd`, `systemctl`) wajib menggunakan `std::process::Command::new(binary_path).args(&validated_args)` tanpa melewati shell.
   - *Alasan:* Sekalipun Control Plane mengalami kompromi sebagian, penyerang tidak bisa menyuntikkan perintah arbitrer atau shell metacharacter ke host klien.
3. **Snapshot, Dry-Run Validation, Anti-Lockout SSH, & Auto-Rollback Atomik:**
   - *Keputusan:*
     - `ssh.harden`: membuat salinan snapshot state, menulis `/etc/ssh/sshd_config.d/99-kawalops.conf`, menjalankan `sshd -t`; bila gagal langsung menghapus/memulihkan file snapshot sebelum `reload` dan mengembalikan status `rolled_back`.
     - `nginx.headers`: menyimpan snapshot config, menulis snippet terisolasi, menjalankan `nginx -t`; bila gagal langsung pulih ke snapshot.
     - `firewall.rule`: membaca port listening SSH aktif (`sshd` config / `/proc/net/tcp*`) terlebih dahulu; apabila aturan akan menutup port SSH aktif atau port `22`, playbook ditolak pra-eksekusi (`anti_lockout_rejected`).
     - `pkg.upgrade`: memvalidasi nama paket `[a-zA-Z0-9.+_-]+` dan memeriksa service check pasca-upgrade; mencatat versi sebelum (`before_state`) dan sesudah (`after_state`).
     - `service.restart`: terbatas pada allowlist layanan non-destruktif (`ssh`, `sshd`, `nginx`) dan memverifikasi status aktif (`systemctl is-active`) setelah restart.
   - *Alasan:* Menghindari outage produksi atau terkuncinya akses SSH admin akibat remediasi otomatis.
4. **Otorisasi RBAC (`Owner`, `Admin`, `DevOps`) + MFA TOTP + Kuota Paket:**
   - *Keputusan:* Permintaan remediasi (`POST /api/v1/remediations`) mewajibkan izin `remediation.execute` (dimiliki `owner`, `admin`, serta `devops` dalam `control_plane_rbac.json` tanpa menurunkan batasan `security_analyst` atau `read_only_auditor`), wajib menyertakan verifikasi kode TOTP MFA pengguna aktif (*Pessimistic Confirmation*), serta memeriksa batas kuota `max_remediations_per_month` pada `SubscriptionQuotaGuard` (`Trial`/`Lite`: ditolak `403`/`402`; `Standar`: maks. 10/bulan; `Plus`/`Pro`/`Ultra`: unlimited).

## Risks / Trade-offs

- **[Risiko] Pengembalian kondisi `pkg.upgrade` pada package manager OS (`apt`/`dnf`) tidak selalu sebersih file konfigurasi:**
  - *Mitigasi:* Snapshot pra-eksekusi menyimpan versi paket sebelumnya + config service terkait sehingga bila layanan gagal healthcheck pasca-upgrade, agent mencoba downgrade versi paket tersimpan bila tersedia di cache lokal dan langsung memberi status `rolled_back` / `failed` + alert FCM kritis ke operator.
- **[Risiko] Jam sistem (clock skew) pada host klien menggagalkan validasi `expires_at`:**
  - *Mitigasi:* Menyelaraskan jendela TTL perintah yang cukup wajar (mis. 15 menit) dan menyertakan server timestamp pada respons heartbeat mTLS untuk deteksi skew.
