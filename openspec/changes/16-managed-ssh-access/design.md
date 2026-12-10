# Design

## Context

Change 13 sudah membuka klien OpenSSH dengan host key yang dipin. Passphrase panel diverifikasi oleh KawalOps, sedangkan akun dan key SSH tetap disediakan operator. Change 14 menyediakan kanal retirement terbatas dan arsip tenant. Change ini menambahkan kredensial per operator dan per perangkat serta menghubungkan lifecycle SSH itu ke retirement.

## Goals / Non-Goals

- Jalankan setup passphrase dan MFA sebelum Control Plane mengeluarkan perintah Add Server.
- Buka koneksi berikutnya dari perangkat terdaftar dengan passphrase key SSH setelah otorisasi sesi web dan pemeriksaan fingerprint host.
- Cabut akses yang dibuat KawalOps dan pertahankan akses administratif pelanggan.
- Perluasan ini tidak menyediakan tunnel, terminal berbasis browser, atau eksekusi perintah melalui agent.

## Decisions

1. **Registrasi perangkat dan server.** Buat pasangan key SSH operator pada perangkat. Wizard meminta passphrase baru, mengenkripsi private key di perangkat, lalu mengonfirmasi bahwa key dapat dibuka kembali sebelum mengeluarkan token instalasi sekali pakai. Kirim public key dan bukti kepemilikan key saja bersama enrollment yang terikat tenant, server, operator, perangkat, dan MFA. Perintah instalasi tidak memuat passphrase atau private key.
2. **Pemisahan kredensial.** Pertahankan identitas mTLS yang mengautentikasi agent dan pin publik signer yang memverifikasi tugas remediasi. Key SSH operator tidak memberi akses ke kanal itu. Jika perlu verifier tambahan untuk kebijakan login panel, simpan salt dan hash Argon2id terpisah dari key. Private key operator tetap terenkripsi di perangkat dan tidak diunggah.
3. **Persetujuan lokal dan sertifikat pendek.** Installer menawarkan konfigurasi OpenSSH yang dibatasi untuk akun non-root pilihan admin host. Nama akun default `kawalops` dan port default 22. Jika akun default belum ada, installer dapat membuatnya setelah persetujuan lokal untuk retirement dan otorisasi SSH. Akun lokal yang sudah ada dipertahankan. Jika izin retirement belum tersedia, setup SSH baru berhenti dan layanan monitoring tetap tersedia. Tidak memberi sudo atau forwarding secara otomatis. Penanda tangan lokal yang terisolasi memakai CA SSH khusus host. KawalOps hanya meminta sertifikat untuk principal dan public key terdaftar melalui operasi tetap yang terotorisasi. Sertifikat berlaku maksimal lima menit untuk membuka koneksi baru. Simpan bukti otorisasi dan metadata dalam tenant yang sama di bawah RLS. Klien OpenSSH operator memverifikasi fingerprint host dan membuka private key dengan passphrase lokal. Setelah sesi web sah, tidak perlu memasukkan password akun OS lagi. Perangkat baru dan perubahan key memerlukan MFA serta enrollment perangkat.
4. **Pencabutan dan uninstall.** Kunci penerbitan sertifikat saat konfirmasi revoke atau uninstall diterima. Untuk host online, terima dan terapkan sinyal retirement lewat mTLS terbatas. Hapus otorisasi publik serta artefak yang tercatat sebagai milik pemasangan KawalOps, uji `sshd -t` sebelum reload dan pulihkan konfigurasi bila gagal. Kirim bukti pembersihan, lalu cabut sisa sertifikat mTLS retirement. Pertahankan log tenant dan data server di Control Plane. Koneksi SSH yang sudah terbuka hanya dilaporkan tertutup jika dapat diidentifikasi sebagai sesi KawalOps dan sudah dihentikan oleh host. Jika host offline, tandai pembersihan belum terkonfirmasi. Sertifikat yang sudah terbit tetap tunduk pada TTL dan jam host.
5. **Distribusi dan fail-safe.** Gunakan installer bertanda tangan dan update di tempat dengan rilis R2 yang dipin. Gunakan systemd, antrean PostgreSQL, dan kanal mTLS yang tersedia dengan batas waktu dan ukuran. Pertahankan plafon agent 30 MB dan backend 256 MB pada VPS 4 GB. Validasi jalur akses pelanggan dan sediakan prosedur pemulihan lokal sebelum mengaktifkan SSH terkelola. Rilis ini memerlukan Change 14 pada basis rilis serta tes Linux dengan OpenSSH sebelum deploy.

## Risks / Trade-offs

- Ketersediaan koneksi baru bergantung pada perangkat yang menyimpan key dan host yang bisa menerbitkan sertifikat. Kehilangan perangkat memerlukan registrasi ulang dengan MFA.
- Owner memilih aplikasi penghubung lokal untuk menyerahkan sertifikat ke OpenSSH. Impor berkas key terenkripsi dilakukan sekali. Setelah itu, aplikasi penghubung menerima referensi satu kali yang berumur pendek untuk koneksi, mengambil sertifikat setelah membuktikan perangkat dan memeriksa fingerprint host, lalu membuka OpenSSH lokal. Validasi integrasi dan fallback per OS menjadi bagian uji rilis.
- Batas waktu sertifikat mengurangi kesempatan memakai kredensial lama. Penghentian sesi SSH yang sudah terbuka dan verifikasi penghapusan file tetap memerlukan host yang bisa dijangkau.


## Format Enrollment Perangkat

Wizard uji coba memakai key Ed25519. Berkas perangkat memuat versi `kawalops-managed-ssh-v1`, ID perangkat, public key, salt, IV, dan PKCS#8 terenkripsi. AES-256-GCM mengautentikasi versi, ID dan public key, dengan key turunan PBKDF2-SHA256 600.000 iterasi. Passphrase dan private key hasil dekripsi dipakai di perangkat. Yang dikirim ke server adalah public key, ID perangkat dan tanda tangan challenge yang terikat pada sesi dan aset. Format ini belum merupakan file key OpenSSH dan memerlukan impor oleh aplikasi penghubung.
