# Design

## Context

`ManagedSshPanel` meminta sertifikat kepada penerbit Change 16 dan sekarang membuka skema URI aplikasi penghubung. Pendaftaran perangkat dan otorisasi tertaut pada tenant melalui Rust dan PostgreSQL. Browser menyediakan WebSocket untuk koneksi dua arah. Endpoint OpenSSH pada VPS tetap melayani SSH standar.

## Goals / Non-Goals

- Buka dialog terminal di dashboard `https://kawalops.neuracakrawira.asia`, dengan jalur API dan WebSocket pada `https://api.kwo.neuracakrawira.asia`. Pertahankan koneksi admin yang telah tersedia.
- Simpan key perangkat dalam bentuk terenkripsi pada IndexedDB. Pendaftaran pertama dan pemulihan browser memakai MFA. Permintaan sesi berikutnya memakai bukti kepemilikan key, sesi dashboard yang sah, dan passphrase lokal.
- Lingkup terminal ini adalah satu koneksi interaktif yang diautentikasi ke host yang dipilih. Upload skrip, forwarding jaringan, otomasi perintah agent, akses jaringan privat yang belum disetujui, dan perekaman isi terminal berada di luar lingkup.

## Decisions

1. **Identitas SSH end-to-end.** Gunakan pustaka SSH terpelihara yang dapat menjalankan kriptografi di browser, dengan dukungan sertifikat Ed25519 OpenSSH, host pin, PTY, perubahan ukuran, dan penutupan sesi. Uji WASM dan Ubuntu memverifikasi Go x/crypto/ssh dengan sertifikat Ed25519, pin host, PTY, dan resize. Modul Go hanya dibangun sebagai klien WASM. Backend tetap Rust. Gunakan Web Worker untuk mengisolasi rapat siklus hidup key. Terapkan CSP yang ketat dan uji penguraian output terminal pada browser. Penerbit Change 16 tetap menandatangani sertifikat. Browser memverifikasi host key sebelum autentikasi ke OpenSSH dan menolak perubahan pin hingga disetujui ulang.
2. **Relay terbatas.** Rust mengotorisasi dan mengonsumsi otorisasi sesi satu kali secara atomik dengan konteks RLS. Gunakan jalur WebSocket TLS dengan origin dashboard eksak dan bukti sesi yang terikat perangkat. Hindari token di URL dan log. Destination berasal dari profil aset yang disetujui admin, terikat kepada endpoint yang identitasnya diverifikasi, serta menggunakan alamat hasil verifikasi untuk koneksi. Relay backend menghubungi soket Unix milik systemd untuk aset itu. Unit native systemd-socket-proxyd memiliki tujuan TCP statis dan pengecualian egress yang terbatas pada alamat tujuan tersebut. Tolak alamat lokal, privat, metadata, tujuan yang berubah, dan akses host di luar daftar yang diotorisasi pada rollout awal. Pembatasan ini diterapkan independen dari data browser. Relay meneruskan data lapisan SSH tanpa membuka isi shell atau memegang key operator.
3. **Kendali kapasitas dan pencabutan.** Terapkan kuota per pengguna, tenant, dan node, pembatasan laju dan ukuran frame, buffering terbatas, timeout handshake serta sesi, dan penutupan dua arah saat kegagalan atau shutdown. Kaitkan logout, pencabutan perangkat, dan retirement dengan invalidasi dan tenggat penutupan transport. Selesaikan audit dengan waktu, aktor, tenant, aset, perangkat, dan alasan penutupan.
4. **Rollout dan pemulihan.** Rilis di balik flag yang default-nya mati. Uji pada server yang disiapkan khusus dan ukur anggaran memori serta CPU bare-metal sebelum mengaktifkan produksi. Siapkan rollback flag yang menutup transport browser. Pengguna masih dapat memakai OpenSSH lokal sesuai Change 16 saat rollback.

## Risks / Trade-offs

- Relay memerlukan jalur ke port SSH server, dengan persetujuan admin host atas pembatasan sumber jaringan. Deployment pertama hanya menjangkau endpoint publik yang terverifikasi dan diizinkan. Firewall dan rute operasional perlu ditinjau sebelum penggunaan produksi.
- Browser merupakan pemegang key pengguna. Aset aplikasi harus diperlakukan sebagai komponen sensitif. Uji pemulihan dan pendaftaran ulang setelah data penyimpanan terhapus.
- Sertifikat pendek membatasi autentikasi baru. Sesi aktif memerlukan penutupan transport eksplisit. Tampilkan status proses host hanya jika terverifikasi.

Rujukan transport: [WebSocket client applications](https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API/Writing_WebSocket_client_applications) dan [RFC 6455](https://www.rfc-editor.org/info/rfc6455/).
