# Tasks

## 1. Arsip dan Otorisasi

- [x] 1.1 Tambahkan status dan penyimpanan retirement dengan isolasi RLS, histori append-only, transaksi idempoten dan relasi aset yang mempertahankan riwayat.
- [x] 1.2 Tambahkan alur konfirmasi uninstall, arsip, dan cabut segera dengan RBAC dan MFA. Blokir DELETE fisik Server dari dashboard, cabut akses SSH KawalOps dan enrollment, serta batalkan pekerjaan operasional tertunda.

## 2. Pembersihan di Host

- [x] 2.1 Batasi sertifikat retirement pada pengambilan tugas dan laporan. Validasi signature, tenant, agent, nonce dan TTL serta buat transisi final yang dapat diulang dengan aman.
- [x] 2.2 Tambahkan eksekutor uninstall lokal terkompilasi dengan opt-in yang eksplisit. Verifikasi ownership komponen, hentikan layanan, bersihkan artefak agent dan tangani rujukan konfigurasi secara atomik dengan validasi serta rollback.
- [x] 2.3 Tambahkan status dashboard serta panduan untuk host offline, opt-in yang belum tersedia, dan hasil yang belum terverifikasi.

## 3. Verifikasi

- [x] 3.1 Uji konfirmasi, RBAC/MFA, RLS, idempotensi, pencabutan akses dan preservasi riwayat dengan PostgreSQL 16.
- [ ] 3.2 Uji host Linux staging yang online dan offline, TTL, pekerjaan yang sedang berjalan, validasi Nginx dan perlindungan konfigurasi pelanggan. Jalankan `cargo check`, `cargo test`, tes frontend serta `npm run build`.
- [x] 3.3 Jalankan `openspec validate 14-retire-agent-and-archive-server --strict --no-interactive` dan catat hasil serta blocker di `docs/AI_HANDOFF.md`.
