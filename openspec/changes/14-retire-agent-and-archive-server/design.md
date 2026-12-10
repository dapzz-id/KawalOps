# Design

## Context

`ServersPage.tsx` dan `ServerDetailPage.tsx` sudah meminta konfirmasi untuk revokasi agent. `agent_controller::revoke` mencabut sertifikat dan hapus profil SSH KawalOps. `asset_controller::delete` menulis snapshot audit lalu menghapus aset. Jika sertifikat langsung dicabut, agent kehilangan kanal yang diperlukannya untuk menerima dan melaporkan uninstall.

## Goals / Non-Goals

**Goals**

- Mulai decommission melalui konfirmasi otoritatif, MFA, dan izin tenant.
- Hentikan akses operasional segera, beri waktu terbatas untuk pembersihan lokal, dan simpan riwayat aset.
- Nyatakan hasil pembersihan berdasarkan bukti yang benar-benar diterima.

**Non-Goals**

- Blockchain, perubahan retensi historis global, penghapusan Control Plane, atau pengelolaan akun dan key SSH milik sistem.
- Terminal jarak jauh, upload skrip, serta konfigurasi bebas dari dashboard.
- Inventaris dan pengeditan virtual host serta perubahan otorisasi pemindaian.

## Decisions

1. **Arsip dan revokasi dipisahkan dari penghapusan fisik.** Gunakan status retirement dan arsip tenant melalui RLS. Pertahankan ID server, riwayat temuan, dan audit. Jangan beri route aset Server jalur DELETE fisik. Konfirmasi tindakan menghapus kemampuan Execute, membatalkan job tertunda, mencabut token enrollment dan akses profil SSH, serta menyimpan kejadian append-only. Retensi dataset operasional mengikuti kebijakan yang sudah berlaku.
2. **Kanal pembersihan terbatas.** Ketika admin host telah memberi opt-in lokal, backend menawarkan satu tugas uninstall yang ditandatangani dan terikat pada tenant, agent, ID permintaan, nonce dan TTL. Selama jendela retirement, sertifikat hanya dapat mengambil tugas itu dan mengirim hasilnya. Agent tanpa opt-in, offline melampaui jendela, atau yang dicabut segera memerlukan pembersihan manual di host. Dashboard menampilkan keadaannya.
3. **Uninstall terkompilasi dan terbatas.** Eksekutor lokal yang dipasang serta diizinkan admin menghapus unit, drop-in, aturan, biner dan state yang dapat dibuktikan dibuat KawalOps. Batasi haknya ke operasi tetap dan path terdaftar. Perlakukan konfigurasi yang telah diubah operator dan include yang masih dirujuk sebagai pekerjaan yang perlu pemeriksaan. Pertahankan hardening web yang sudah diterapkan dengan mentransfer ownership bila disetujui lokal atau berhenti dengan status perlu tindakan. Jangan menyentuh akun, host key SSH, konfigurasi aplikasi atau sertifikat pelanggan. Validasi dan pulihkan perubahan konfigurasi layanan jika pemeriksaan gagal.
4. **Hasil dan pencabutan terminal.** Simpan permintaan idempoten per agent. Catat bukti pembersihan yang dilaporkan host untuk setiap kelompok komponen. Cabut sertifikat terakhir setelah laporan target yang sah, atau saat TTL habis. Jika koneksi terputus sebelum bukti, catat status belum terverifikasi. Cabut Segera tetap memberikan opsi pencabutan tanpa menunggu uninstall.
5. **Anggaran.** Pakai transaksi PostgreSQL dan kanal agent yang sudah ada, tanpa daemon tambahan permanen. Jalankan helper lokal hanya saat decommission. Batasi hasil audit pada metadata dan terapkan RLS untuk riwayat, akses, dan bukti penyelesaian.

## Risks / Trade-offs

- Host yang sudah tidak bisa dihubungi tidak bisa dikonfirmasi bersih lewat Control Plane.
- Audit append-only dari aplikasi mempertahankan jejak operator. Administrator database tetap memiliki hak administratif di luar aplikasi.
- Konfigurasi Nginx yang merujuk snippet KawalOps perlu diperlakukan sebagai satu kesatuan. Validasi konfigurasi mendahului setiap reload.
