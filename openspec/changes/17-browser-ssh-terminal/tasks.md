# Tasks

## 1. Verifikasi kompatibilitas browser

- [x] 1.1 Buktikan interoperabilitas klien browser dengan OpenSSH, sertifikat Ed25519, host pin, PTY dan perubahan ukuran. Catat pilihan dan alasan pemilihan dependensi.
- [x] 1.2 Siapkan fixture host terdaftar dan pastikan endpoint yang diotorisasi dapat dijangkau lewat jalur egress yang disetujui.

## 2. Otorisasi, transport, dan retirement

- [x] 2.1 Tambahkan status transport dan otorisasi sekali pakai yang terikat ke sesi, perangkat, tenant, aset, dan endpoint. Pertahankan RLS, RBAC, MFA pendaftaran, dan sertifikat pendek Change 16.
- [x] 2.2 Terapkan transport WebSocket terbatas dengan validasi origin dan tujuan, egress terisolasi, kuota, timeout, dan buffer yang dibatasi.
- [x] 2.3 Hubungkan logout, revoke perangkat, dan retirement ke pencabutan transport aktif. Simpan audit metadata dan verifikasi bahwa kanal agent tetap sesuai lingkup.

## 3. Dialog terminal

- [x] 3.1 Tambahkan pendaftaran browser, penyimpanan key terenkripsi, pemulihan setelah data lokal hilang, dan prompt passphrase.
- [x] 3.2 Tampilkan terminal dalam dialog KawalOps dengan status tersambung, kedaluwarsa, pin berubah, host tidak tersedia, dan pencabutan. Verifikasi perilaku fokus serta penutupan dialog.

## 4. Validasi dan rilis

- [x] 4.1 Uji transaksi, isolasi tenant, penolakan replay, origin dan tujuan yang salah, pencabutan sesi aktif, serta pembersihan resource pada kegagalan.
- [x] 4.2 Uji koneksi, input dan resize, salah passphrase, perubahan pin, putus jaringan, dan retirement dari browser ke OpenSSH fixture. Jalankan cargo check dan cargo test, tes frontend, build produksi, dan OpenSpec strict.
- [x] 4.3 Ukur penggunaan memori dan CPU dalam anggaran 4 GB. Dokumentasikan persetujuan jaringan host, flag rollout, rollback, dan verifikasi produksi sebelum aktivasi.
