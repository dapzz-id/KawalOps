# Rollout enrollment SSH browser satu langkah

Change 18 dipasang sebagai satu rilis backend, frontend, worker WASM dan agent. Dashboard menggunakan https://kawalops.neuracakrawira.asia. API menggunakan https://api.kwo.neuracakrawira.asia. Jalur agent baru berada di balik flag `BROWSER_SSH_AGENT_RELAY_ENABLED`, dengan nilai awal nonaktif.

## Control Plane

1. Build backend dengan `cargo build --release --locked --manifest-path backend/Cargo.toml`. Di frontend, jalankan `npm ci` lalu `VITE_API_BASE_URL=https://api.kwo.neuracakrawira.asia npm run build:browser-ssh`.
2. Terapkan migrasi SQLx `20261210000026` melalui prosedur produksi. Publikasikan direktori `assets/` dan `browser-ssh/` sebelum mengganti index.html di root vhost aktif. Jalur WebSocket browser dan CSP worker Change 17 tetap dipakai.
3. Di server HTTPS API, tambahkan blok regex upgrade agent untuk `/agent/v1/.../ssh/browser/...` dari `infra/nginx/kawalops.conf`. Blok itu harus menerapkan verifikasi sertifikat klien dan header rahasia Nginx yang sama dengan ingestion. Uji `nginx -t` dan reload Nginx. Gunakan vhost dan sertifikat yang saat ini aktif.
4. Pastikan flag `BROWSER_SSH_ENABLED=true`. Untuk pilot, aktifkan `BROWSER_SSH_AGENT_RELAY_ENABLED=true` setelah rute agent diverifikasi. Restart backend dan periksa health API. Biarkan pemetaan relay lama tersedia selama transisi.

## Rilis agent dan pemasangan

1. Build agent dengan `cargo build --release --locked --manifest-path agent/Cargo.toml --target x86_64-unknown-linux-musl`. Gunakan arsitektur yang sesuai untuk ARM64. Ikuti panduan rilis Change 15 untuk menghitung SHA-256, menandatangani binary Ed25519 dengan key rilis dan mengunggah installer, binary, checksum serta signature ke bucket R2 privat dengan prefix baru.
2. Setel `AGENT_RELEASE_VERSION` ke prefix tersebut setelah objek terverifikasi. Buat perintah baru dari **Add Server** atau **Update Agent**. Perintah signed release berumur pendek dan dijalankan sekali pada VPS.
3. Saat menambahkan server, buat passphrase SSH dan masukkan MFA dari browser yang sama yang akan dipakai untuk login. Konfirmasikan persiapan SSH lokal di terminal instalasi. Saat update, key browser dan profil penerbit yang sudah valid dipakai kembali. Penerbit baru memerlukan izin uninstall dan OpenSSH non-root pada host.
4. Rilis prompt bawaan cukup dengan installer dan binary agent dari revisi yang sama. Setelah **Update Agent**, buka sesi SSH baru. Akun yang dibuat KawalOps menampilkan `kawalops@hostname:direktori$`. Akun milik admin memakai konfigurasi shell yang sudah ada.
4. Setelah heartbeat pertama yang melaporkan penerbit, buka **SSH terkelola → Buka SSH**. Masukkan passphrase saat Add Server, tunggu sertifikat terbit, dan uji `whoami`. Server yang memakai relay outbound tidak memerlukan konfigurasi proxy per aset. Pastikan log OpenSSH menunjukkan penerimaan sertifikat bagi akun yang terdaftar.

Persiapan remediasi Nginx sekarang tersedia dari temuan clickjacking dan inventaris origin yang cocok. Host tanpa konfigurasi Nginx yang dapat divalidasi tetap bisa menjalankan monitoring dan SSH.

## Bukti staging

Pada PostgreSQL 16, Chromium melalui TLS Nginx dan backend rilis berhasil membuka shell OpenSSH melalui stream mTLS, memverifikasi pin host, menjalankan `whoami`, melakukan resize dan menangani putusnya jalur. Pengarsipan dengan MFA mencabut sesi aktif. Fixture mengimplementasikan sisi protokol agent untuk uji terpadu. Binary agent rilis, penerbit sertifikat lokal dan instalasi OpenSSH diuji terpisah, termasuk percobaan ulang dan konflik akun. Anggaran scanner disimulasikan dengan reservasi 900 MiB di slice 4 GiB tanpa OOM.

Build agent dan tanda tangan diuji secara lokal. Pengunggahan ke bucket privat dan pergantian versi produksi dijalankan saat rilis produksi.

## Rollback

Ubah `BROWSER_SSH_AGENT_RELAY_ENABLED=false` dan restart backend. Jalur Change 17 tetap dapat dipakai pada server yang sebelumnya memiliki endpoint statis dan unit relay aktif. Pertahankan perangkat, identitas mTLS dan izin lokal yang sudah tersedia. Jika rollback binary diperlukan, gunakan versi agent R2 sebelumnya dan pasangkan backend/frontend yang kompatibel. Biarkan migrasi aditif terpasang selama rollback aplikasi.
