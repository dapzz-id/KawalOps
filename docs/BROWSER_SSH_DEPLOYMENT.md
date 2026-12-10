# Rollout Terminal SSH Browser

Change 17 memakai dashboard `https://kawalops.neuracakrawira.asia` dan API `https://api.kwo.neuracakrawira.asia`. Kode dijalankan dengan Terminal Browser dalam keadaan nonaktif sampai rute dan egress host diverifikasi. Aplikasi penghubung Change 16 tetap tersedia saat fitur nonaktif.

## Prasyarat

- Gunakan host Linux staging dengan OpenSSH dan agent yang sudah menerbitkan sertifikat Change 16, akun non-root, pin host yang telah diperiksa, dan admin yang mengizinkan alamat egress Control Plane. Catat UUID aset Server yang benar. Untuk produksi, buat persetujuan dan pembatasan firewall di host tujuan sebelum mengaktifkan transport.
- Gunakan endpoint publik berupa alamat IP tetap yang telah dipetakan ke server itu. Nama domain yang diproksikan CDN dapat tetap digunakan oleh dashboard, sementara tujuan TCP SSH memakai endpoint OpenSSH yang disetujui. Host key tetap dipin oleh browser.
- Verifikasi kernel menjalankan pembatasan IP systemd untuk service relay. Jika fitur tersebut tidak tersedia, siapkan pembatasan egress yang setara sebelum aktivasi. Uji penolakan koneksi di luar endpoint yang diotorisasi.
- Verifikasi kapasitas dengan beban maksimum yang diharapkan pada VPS 4 GB dan satu scanner. Default aplikasi membatasi total delapan socket, satu sesi per pengguna, dan tiga per tenant. Tiap instance systemd membatasi tiga koneksi dengan `MemoryMax=12M`.

## Build dan konfigurasi

1. Build backend dengan `cargo build --release --locked --manifest-path backend/Cargo.toml`. Terapkan migrasi `20261210000024` memakai prosedur SQLx yang berlaku.
2. Dari `frontend`, jalankan `npm ci` dan `VITE_API_BASE_URL=https://api.kwo.neuracakrawira.asia npm run build:browser-ssh`. Gunakan Go 1.26 atau versi kompatibel yang lulus build Go dan uji browser. Distribusikan `dist/assets/`, `dist/browser-ssh/`, dan `dist/index.html` dengan aset diunggah sebelum indeks.
3. Gunakan konfigurasi WebSocket API dan CSP untuk aset worker di `infra/nginx/kawalops.conf`. Pertahankan root SPA dan sertifikat produksi yang sudah terpasang. Pastikan worker memuat WASM sebagai `application/wasm` dan jalankan `nginx -t` sebelum reload.
4. Salin template `infra/systemd/kawalops-browser-ssh@.socket` dan `infra/systemd/kawalops-browser-ssh@.service` ke lokasi unit systemd pada Control Plane. Untuk setiap UUID aset yang disetujui, buat `/etc/kawalops/browser-ssh/<uuid>.env` milik root yang berisi `KAWALOPS_BROWSER_SSH_ADDRESS=<IP-publik>:<port>`. Tambahkan drop-in `IPAddressAllow=<IP-publik>` pada service instance yang sama. Gunakan `systemctl daemon-reload`, lalu aktifkan socket instance itu. Jaga direktori konfigurasi di bawah kendali admin host.
5. Di `/opt/kawalops/.env`, tetapkan `BROWSER_SSH_ENDPOINTS` ke JSON objek dengan UUID aset sebagai key. Setiap entri memuat `address` dan `host_key_fingerprint` yang sama dengan unit proxy dan profil OpenSSH host yang disetujui. Setelah verifikasi, ubah `BROWSER_SSH_ENABLED=true` dan restart backend.
6. Validasi pada aset staging dulu. Buka **Buka SSH**, daftarkan browser dengan MFA, lalu login memakai passphrase. Uji login, resize, salah passphrase, perubahan pin, logout, revoke perangkat, dan retirement. Penutupan terminal menutup koneksi SSH KawalOps. Status proses host memerlukan verifikasi terpisah.

## Rollback

Tetapkan `BROWSER_SSH_ENABLED=false`, restart backend, lalu hentikan socket dan service instance browser yang tidak lagi digunakan. Periksa bahwa dialog browser berhenti tersedia dan alur aplikasi penghubung lokal tetap tersedia. Agent, izin OpenSSH host, dan bukti kepemilikan domain mengikuti alurnya masing-masing.

Rujukan isolasi relay [systemd-socket-proxyd](https://www.freedesktop.org/software/systemd/man/latest/systemd-socket-proxyd.html).
