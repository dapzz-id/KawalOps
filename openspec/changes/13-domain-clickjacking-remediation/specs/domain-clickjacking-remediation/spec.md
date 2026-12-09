# Spec Delta

## Purpose

Menutup temuan clickjacking milik aset Domain melalui virtual host Nginx yang telah diotorisasi oleh administrator server.

## ADDED Requirements

### Requirement: Ikatan Domain dan Agent Terverifikasi

Backend MUST menawarkan target hanya untuk rule clickjacking yang dikenali pada Domain dengan kepemilikan terverifikasi dan agent aktif satu tenant. Agent MUST mengonfirmasi ikatan virtual host yang diizinkan secara lokal melalui mTLS dan memeriksa ulang target sebelum menulis. Perintah bertanda tangan MUST terikat ke temuan, agent, hostname dan versi ikatan.

#### Scenario: Operator menyetujui perbaikan pada server yang cocok

- **WHEN** operator mengonfirmasi target dan kebijakan framing lalu backend memeriksa ulang ikatan, status agent, kesiapan key, mode, RBAC, MFA segar, dan kuota
- **THEN** backend MUST membuat satu job idempoten untuk agent tersebut menggunakan kuota remediasi yang berlaku

#### Scenario: Ikatan stale atau lintas tenant

- **WHEN** request menunjuk agent tenant lain, ikatan dicabut, agent tidak siap, atau target virtual host berubah sejak preview
- **THEN** backend MUST menolak persetujuan tanpa mengantrekan job baru atau mengurangi kuota. Agent MUST menolak job lama yang sudah antre bila pengikatan lokal berubah

### Requirement: Perubahan Terisolasi dan Verifikasi Clickjacking

Playbook MUST memakai `'none'` atau `'self'` dengan X-Frame-Options konsisten, menjaga direktif CSP serta header lain, dan membatasi perubahan pada virtual host yang disetujui. Agent MUST menolak cakupan ambigu atau konflik kebijakan. Agent MUST mengambil snapshot, menjalankan `nginx -t`, reload setelah validasi lulus, memeriksa kesehatan virtual host serta header efektif, dan melakukan rollback bila perubahan lokal gagal.

#### Scenario: Nginx gagal validasi atau health check

- **WHEN** validasi sintaks, reload, atau pemeriksaan virtual host lokal gagal sesudah penulisan
- **THEN** agent MUST memulihkan snapshot, memverifikasi pemulihan sejauh dapat dilakukan, dan melaporkan hasil rollback tanpa mengubah triage menjadi Resolved

#### Scenario: CDN menghapus header setelah perubahan origin

- **WHEN** origin lolos pemeriksaan tetapi pemeriksaan HTTPS terhadap URL temuan melalui pemindai eksternal tidak memperoleh bukti proteksi efektif
- **THEN** dashboard MUST menampilkan remediasi origin dan hasil verifikasi publik secara terpisah. Temuan MUST tetap belum terverifikasi

#### Scenario: Proteksi dikonfirmasi pada URL temuan

- **WHEN** pemeriksaan publik terotorisasi mengonfirmasi kebijakan framing efektif pada URL temuan setelah perubahan
- **THEN** dashboard MUST menampilkan hasil verifikasi pada temuan yang sama

### Requirement: Persiapan Virtual Host dari Perintah Installer

Perintah install dan update MUST menerima pilihan Domain HTTPS terverifikasi di tenant yang sama. Installer MUST menemukan satu virtual host yang cocok dan menampilkan target perubahan di terminal lokal. Installer MUST meminta konfirmasi lokal sebelum perubahan, membuat snippet dan daftar otorisasi, serta memvalidasi dan reload Nginx dengan rollback jika gagal.

#### Scenario: Admin host menolak atau virtual host ambigu

- **WHEN** admin menolak konfirmasi, tidak ada terminal lokal, atau target Nginx ambigu
- **THEN** installer MUST mempertahankan konfigurasi Nginx dan melaporkan bahwa persiapan origin belum selesai

#### Scenario: Persiapan berhasil

- **WHEN** admin host menyetujui virtual host tunggal dan validasi serta reload berhasil
- **THEN** agent MUST dapat melaporkan origin melalui heartbeat. Mode dan persetujuan ikatan di dashboard tetap mengikuti aturan yang berlaku
