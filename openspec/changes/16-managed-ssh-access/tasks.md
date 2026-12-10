# Tasks

## 1. Enrollment dan Registrasi Perangkat

- [x] 1.1 Tambahkan registrasi public key dan enrollment bound di PostgreSQL dengan RLS, RBAC, MFA, TTL, idempotensi, dan audit.
- [x] 1.2 Tambahkan wizard passphrase, penyimpanan key terenkripsi di perangkat, dan pemeriksaan format serta pemulihan sebelum perintah instalasi ditampilkan.

## 2. Akses OpenSSH

- [x] 2.1 Tambahkan konfigurasi issuer per host dan akun terotorisasi melalui installer bertanda tangan, dengan validasi dan rollback konfigurasi sshd.
- [x] 2.2 Tambahkan API dan jalur lokal untuk sertifikat pendek, pin fingerprint host, rotasi key, kehilangan perangkat, dan penolakan akses silang tenant/perangkat/server.

- [x] 2.3 Tetapkan default akun KawalOps dan port 22, wajibkan izin retirement sebelum setup SSH, dan verifikasi kepemilikan akun buatan installer.

## 3. Retirement

- [x] 3.1 Integrasikan penghentian penerbitan dan pembersihan artefak milik KawalOps dengan Change 14, termasuk jadwal kedaluwarsa, host offline, status terminal, dan audit append-only.
- [x] 3.2 Verifikasi pembersihan artefak dan efek pada koneksi baru maupun koneksi yang sudah terbuka, serta akses lokal darurat administrator.

## 4. Verifikasi dan Rilis

- [x] 4.1 Jalankan tes PostgreSQL untuk RLS, MFA, replay dan pencabutan, cargo check/test, tes frontend, build, dan OpenSpec strict.
- [ ] 4.2 Uji Add Server, login dan uninstall pada staging Linux dengan OpenSSH. Dokumentasikan klien lokal yang didukung, update VPS, rollback dan hasil di docs/AI_HANDOFF.md.
