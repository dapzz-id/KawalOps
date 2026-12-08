# Spec Delta

## Purpose

Memungkinkan eksekusi perbaikan celah keamanan berizin manusia secara aman pada host Linux ber-agent melalui mode opt-in lokal `--mode=remediate-allowlisted`, katalog playbook allowlisted bertanda tangan Ed25519 tanpa RCE, persetujuan *Pessimistic Confirmation* + MFA, serta snapshot dan *auto-rollback*.

## ADDED Requirements

### Requirement: Mode Opt-In Lokal Wajib dan Penolakan Aktivasi Jarak Jauh
`kawalops-agent` MUST berjalan secara default dalam mode `--mode=readonly` dan hanya boleh mengaktifkan kemampuan remediasi ketika dijalankan secara lokal di server target dengan argumen `--mode=remediate-allowlisted`, tanpa menyediakan mekanisme aktivasi mode remediasi dari Control Plane cloud.

#### Scenario: Penolakan eksekusi playbook saat agent masih berjalan `--mode=readonly`
- **WHEN** operator mengajukan atau biner agent menerima tugas remediasi sementara host target masih menjalankan `kawalops-agent --mode=readonly`
- **THEN** Backend Rust dan biner `kawalops-agent` MUST menolak eksekusi playbook dengan kode status terstruktur tanpa mengubah berkas atau layanan apa pun pada sistem klien

### Requirement: Eksekusi Terbatas pada Hardcoded Allowlisted Playbooks Tanpa RCE
Agent dan Backend Rust MUST hanya mengizinkan eksekusi katalog playbook hardcoded bertanda tangan kriptografis **Ed25519** (`pkg.upgrade`, `ssh.harden`, `nginx.headers`, `firewall.rule`, `service.restart`) melalui pemanggilan argumen proses langsung tanpa shell interpreter, serta wajib memblokir setiap payload tak bertanda tangan, skrip bebas, maupun parameter berkarakter shell.

#### Scenario: Penolakan playbook tidak terdaftar atau parameter injeksi shell
- **WHEN** permintaan remediasi mencoba mengirim ID playbook di luar allowlist (misalnya `shell.exec`) atau parameter nama paket berisi `openssl; rm -rf /`
- **THEN** validator Backend dan verifikator di `kawalops-agent` MUST menolak payload tersebut, menolaknya di eksekutor tanpa pernah memanggil interpreter shell, dan mencatat anomali ke `audit_logs`

### Requirement: Alur HITL Pessimistic Confirmation, Verifikasi MFA, RBAC, dan Kuota
Setiap pembuatan `remediation_jobs` MUST melewati *Pessimistic Confirmation* eksplisit oleh role yang berizin (`remediation.execute` pada `Owner`, `Admin`, atau `DevOps` sesuai matriks RBAC), verifikasi TOTP MFA segar, dan penegakan kuota paket melalui `SubscriptionQuotaGuard` (`Trial` & `Lite` dikunci baca-saja, `Standar` maks. 10/bulan).

#### Scenario: Penolakan permintaan remediasi tanpa MFA valid atau pada paket Trial/Lite
- **WHEN** pengguna pada tenant paket `Lite` mencoba menyetujui aksi `pkg.upgrade`, atau pengguna paket `Standar` mengirim permintaan remediasi dengan kode MFA yang salah
- **THEN** Backend Rust MUST menolak permintaan dengan status HTTP `402`/`403`/`401`, tidak menciptakan `remediation_jobs` bertanda tangan, dan tidak mengurangi kuota

### Requirement: Snapshot, Validasi Dry-Run, Anti-Lockout SSH, Auto-Rollback, dan Audit State
Sebelum menerapkan perubahan konfigurasi atau paket, `kawalops-agent` MUST merekam snapshot lokal (`before_state`), menjalankan validasi *dry-run* (`sshd -t`, `nginx -t`, serta pemeriksaan anti-lockout port SSH aktif), memverifikasi kesehatan layanan pasca-perubahan, melakukan *auto-rollback* ke snapshot apabila validasi/healthcheck gagal, dan melaporkan `before_state` serta `after_state` ke `audit_logs`.

#### Scenario: Auto-rollback otomatis saat uji sintaks atau healthcheck pasca-ubah gagal
- **WHEN** `kawalops-agent` menerapkan konfigurasi `nginx.headers` atau `ssh.harden` dan uji validasi sintaks (`nginx -t` / `sshd -t`) atau healthcheck layanan mengembalikan kegagalan
- **THEN** agent MUST memulihkan konfigurasi dari snapshot lokal ke `before_state`, melarang layanan direstart dalam keadaan rusak, dan mengirim laporan status `rolled_back` lengkap beserta `before_state`/`after_state` ke Backend Rust untuk dicatat pada `audit_logs`

#### Scenario: Proteksi anti-lockout mencegah pemblokiran port SSH aktif
- **WHEN** parameter playbook `firewall.rule` mencoba menutup port TCP yang terdeteksi digunakan oleh daemon SSH aktif pada host target
- **THEN** agent MUST menggagalkan aksi pra-eksekusi dengan status penolakan anti-lockout tanpa memodifikasi aturan `ufw`/`firewalld`
