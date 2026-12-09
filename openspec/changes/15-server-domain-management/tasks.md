# Tasks

## 1. Inventaris dan Model Data

- [ ] 1.1 Tambahkan migrasi metadata inventaris dan bukti per tenant dengan RLS, normalisasi nama, batas retensi, serta indeks seperlunya.
- [ ] 1.2 Tambahkan kolektor Nginx/Apache dengan batas ukuran, waktu, sumber konfigurasi, dan laporan mTLS berdelta. Uji alias eksplisit, konfigurasi Certbot, multi-daemon dan input ambigu.
- [x] 1.3 Tambahkan listing dan impor pada controller aset dengan RBAC, kuota, idempotensi, deduplikasi, dan kompatibilitas agent lama.

## 2. Pengelolaan Virtual Host

- [ ] 2.1 Terapkan kontrak operasi terbatas yang disetujui Owner pada request, katalog terkompilasi, tanda tangan, dan pengecekan mode/paket/MFA.
- [ ] 2.2 Tambahkan adapter Nginx dan Apache yang memvalidasi footprint lokal, memakai snapshot, menguji sintaks, memeriksa reload, dan memulihkan konfigurasi pada kegagalan.

## 3. Kepemilikan dan Dashboard

- [ ] 3.1 Integrasikan pembuktian HTTPS melalui agent, expiry, dan invalidasi dengan gerbang pembuatan serta eksekusi pekerjaan Web & API. Pertahankan DNS TXT, HTTP probe dan proteksi SSRF yang ada.
- [ ] 3.2 Tambahkan tab Domain, impor dan verifikasi kelompok, panel tambah/edit dengan konfirmasi otoritatif, serta status CDN, agent lama, atau Read Only.

## 4. Verifikasi dan Rilis

- [ ] 4.1 Uji isolasi tenant dan guardrail melalui PostgreSQL, termasuk pekerjaan tertunda setelah arsip/pencabutan, serta jalankan cargo check, cargo test, tes frontend, build frontend dan OpenSpec strict.
- [ ] 4.2 Uji staging Linux dengan Nginx dan Apache, termasuk virtual host aktif, reload/rollback, pemetaan CDN, DNS berubah, dan kompatibilitas agent versi sebelumnya.
- [ ] 4.3 Tulis runbook dengan tag rilis, nomor migrasi, urutan pembaruan Control Plane/agent, verifikasi kesehatan, dan rollback. Perbarui docs/AI_HANDOFF.md sesuai hasil.
