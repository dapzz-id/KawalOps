# Proposal

## Why

Temuan clickjacking pada aset Domain seperti `akarvana.com` tidak dapat memilih agent pada aset Server yang melayani domain. Pengguna perlu memperbaiki virtual host Nginx yang tepat dari panel **Inspect**, lalu melihat apakah proteksi benar-benar tersedia pada URL publik.

## What Changes

- Tambahkan remediasi Domain untuk temuan clickjacking dari pemindai KawalOps dengan relasi Domain–Agent terverifikasi dan target Nginx yang diizinkan secara lokal. Gunakan playbook `nginx.headers`, persetujuan pengguna, MFA segar, RBAC, kuota paket, dan pemeriksaan pascaperbaikan.
- Pasang public key verifikasi perintah remediasi Ed25519 saat enrollment agent baru, termasuk pada paket yang belum berhak menjalankan remediasi. Paket Standar membuka kelayakan di backend. Administrator host tetap mengaktifkan mode remediasi secara lokal.
- Tambahkan pilihan Domain HTTPS terverifikasi saat membuat perintah install atau update agent. Installer meminta persetujuan admin di terminal sebelum menyiapkan konfigurasi virtual host. Perintah update mempertahankan identitas mTLS dan konfigurasi layanan agent yang sudah terdaftar.
- Satukan pembuatan verifier passphrase SSH dan MFA dalam enrollment. Installer mengambil fingerprint public host key SSH aktif dan agent melaporkannya lewat mTLS.
- Tambahkan toggle Read Only dan Execute di dashboard. Installer dapat meminta izin lokal untuk mode allowlisted. Toggle hanya mengendalikan penerbitan dan pengiriman job bertanda tangan oleh Control Plane, serta memerlukan izin lokal, MFA dan paket Standar atau lebih tinggi.
- Usulkan panel **SSH** pada detail Server untuk membuka klien SSH lokal setelah otorisasi KawalOps. Passphrase baru saat pendaftaran menjadi verifikasi tambahan untuk akses panel dan disimpan sebagai hash Argon2id. SSH menggunakan kredensial pengguna yang dikelola oleh administrator server dan klien SSH.

## Capabilities

### New Capabilities

- `domain-clickjacking-remediation` menyediakan pengikatan target, remediasi virtual host, dan verifikasi respons publik.
- `agent-remediation-key-provisioning` memasang public key verifikasi remediasi saat enrollment.
- `server-ssh-access-panel` memberikan akses ke klien SSH pengguna dari detail Server.

### Modified Capabilities

## Impact

Perluasan Fase 2 setelah MVP mencakup dashboard React, kontrol akses dan penyimpanan tenant di backend Rust/PostgreSQL, serta installer dan playbook Nginx agent Linux. Panel SSH mengandalkan jalur jaringan SSH yang sudah diizinkan administrator host, misalnya VPN. Kontrak agent outbound-only dan larangan remote shell melalui KawalOps tetap berlaku. Cakupan Fase 1 tetap seperti semula.
