# Tasks

## 1. Enrollment dan perangkat browser

- [x] 1.1 Gunakan challenge, MFA, bukti key dan enrollment token untuk mengikat perangkat browser ke agent. Uji RLS, percobaan ulang, expiry, dan penolakan replay pada PostgreSQL.
- [x] 1.2 Simpan key terenkripsi pada IndexedDB saat Add Server dan gunakan key tersebut di Buka SSH. Uji alur React dengan passphrase yang sama, pembaruan server, dan pemulihan pada browser baru.

## 2. Installer dan permukaan dashboard

- [x] 2.1 Sertakan setup penerbit, deteksi fingerprint OpenSSH, persetujuan lokal, validasi dan rollback dalam satu perintah. Uji install bersih, update idempoten dan SSH lokal yang berbenturan pada Ubuntu.
- [x] 2.2 Satukan panel SSH terkelola dan hapus pengaturan penerbit serta origin dari modal install/update. Pindahkan persiapan origin ke domain terpilih. Uji React serta fixture dua vhost, vhost ambigu dan host tanpa Nginx.

## 3. Transport browser melalui agent

- [x] 3.1 Buat dan uji binding tiket, stream HTTPS outbound mTLS dan OpenSSH loopback. Uji penolakan salah tenant, salah agent, replay, serta batas buffer dan slot.
- [x] 3.2 Kaitkan penutupan stream dengan rotasi identitas, pencabutan, kegagalan jaringan dan retirement. Uji sesi aktif hingga putus, status tiap tahap pada browser, serta audit tanpa kredensial atau isi terminal.

## 4. Verifikasi terpadu dan rollout

- [x] 4.1 Jalankan cargo check/test, tes React, build worker WASM dan OpenSpec strict. Uji dari Add Server hingga prompt OpenSSH di browser, jalur lama saat update, dan batas memori pada staging Linux 4 GB.
- [x] 4.2 Validasi prosedur rilis produksi, publikasi R2 dan rollback, lalu catat hasil uji sesungguhnya serta sisa rollout di docs/AI_HANDOFF.md.
- [x] 4.3 Uji prompt awal, perubahan direktori, update idempoten dan konflik konfigurasi melalui OpenSSH pada host Linux.
