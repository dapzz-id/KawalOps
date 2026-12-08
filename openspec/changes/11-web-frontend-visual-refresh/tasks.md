# Tasks

## 1. Fondasi tampilan

- [x] 1.1 Terapkan skala tipografi, jarak, kontras, fokus, target sentuh, dan preferensi reduced motion pada tema dan komponen bersama. Ukur kontras dan periksa kontrol melalui keyboard pada kedua tema.
- [x] 1.2 Tata navigasi desktop dan menu ponsel, konteks organisasi, dan judul halaman. Periksa semua tautan yang tampil untuk pengguna berizin, fokus saat menu dibuka dan ditutup, serta nama organisasi panjang pada lebar 320 px.

## 2. Halaman kerja

- [x] 2.1 Rapikan halaman masuk, registrasi, MFA, dan dashboard ringkasan. Periksa tampilan formulir, QR, kondisi loading dan error, serta urutan ringkasan pada lebar ponsel dan desktop.
- [x] 2.2 Selaraskan daftar dan detail server serta temuan, halaman scan, laporan, notifikasi, tim, dan tagihan. Periksa filter, tabel, kode yang dapat disalin, formulir, dialog, dan panel detail pada 320, 768, dan 1440 CSS px serta zoom 200 persen.
- [x] 2.3 Periksa bahwa triage optimistik, kompensasi saat gagal, konfirmasi tindakan kritis, MFA, dan indikator progres tetap berjalan. Jalankan tes frontend yang ada dan tambahkan uji regresi hanya bila perubahan memunculkan celah yang spesifik.

## 3. Verifikasi integrasi

- [x] 3.1 Jalankan `npm run test`, `npm run build`, dan `openspec validate 11-web-frontend-visual-refresh --strict`. Catat hasil uji peramban beserta lebar layar yang diperiksa, verifikasi diff tetap dalam batas perubahan, dan perbarui handoff.
