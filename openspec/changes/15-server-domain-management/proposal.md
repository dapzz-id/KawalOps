# Proposal

## Why

Operator sudah mengetahui server mana yang terhubung ke KawalOps, tetapi masih harus mendaftarkan domain yang dilayani secara terpisah. Inventaris dari agent dapat mempercepat pendaftaran, perubahan virtual host yang aman, dan verifikasi domain untuk Pemindaian Web & API.

## What Changes

- Tambahkan tab **Domain** pada detail Server. Agent mendeteksi Nginx dan Apache, lalu melaporkan nama host eksplisit dari konfigurasi aktif beserta layanan, protokol, port, dan waktu pemeriksaan.
- Sediakan impor domain dari inventaris, serta formulir tambah dan edit virtual host yang dikelola KawalOps. Perubahan berjalan melalui operasi terkompilasi yang diotorisasi lokal, bertanda tangan, dibatasi paket, dan dikonfirmasi dengan MFA.
- Izinkan verifikasi otomatis untuk domain pada agent aktif tenant yang sama setelah alamat publik membuktikan bahwa permintaan mencapai virtual host yang dilaporkan. Domain yang memenuhi syarat tersedia untuk Pemindaian Web & API tanpa input token manual per domain.
- Beri status yang dapat ditindaklanjuti untuk agent lama, virtual host ambigu, konfigurasi di luar cakupan, dan domain yang belum bisa dibuktikan otomatis. Opsi DNS TXT dan HTTP tetap tersedia.

## Capabilities

### New Capabilities

- `server-domain-management` mengatur inventaris virtual host, perubahan terbatas pada host terdaftar, dan bukti kepemilikan dari agent yang dapat dipakai scanner yang sudah tersedia.

### Modified Capabilities

## Impact

Perluasan Fase 2 setelah MVP. Menyentuh agent Linux, API Rust, penyimpanan tenant PostgreSQL, SPA, dan gerbang otorisasi Pemindaian Web & API yang berasal dari Change 07. Memakai kanal outbound mTLS dan model izin lokal Change 13 serta menghormati siklus arsip Change 14 ketika tersedia. Host yang memakai Nginx maupun Apache memerlukan rilis agent baru. Cakupan rilis awal adalah hostname HTTPS eksplisit dan operasi terstruktur pada konfigurasi terkelola. Provisioning sertifikat TLS, pengelolaan penyedia DNS, terminal, dan perubahan konfigurasi bebas berada di luar cakupan.
