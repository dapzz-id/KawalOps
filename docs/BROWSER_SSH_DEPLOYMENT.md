# Rollout Terminal SSH Browser

Change 17 memakai dashboard `https://kawalops.neuracakrawira.asia` dan API `https://api.kwo.neuracakrawira.asia`. Kode dijalankan dengan Terminal Browser dalam keadaan nonaktif sampai rute dan egress host diverifikasi. Aplikasi penghubung Change 16 tetap tersedia saat fitur nonaktif.

## Prasyarat

- Gunakan host Linux staging dengan OpenSSH dan agent yang sudah menerbitkan sertifikat Change 16, akun non-root, pin host yang telah diperiksa, dan admin yang mengizinkan alamat egress Control Plane. Catat UUID aset Server yang benar. Untuk produksi, buat persetujuan dan pembatasan firewall di host tujuan sebelum mengaktifkan transport.
- Gunakan endpoint publik berupa alamat IP tetap yang telah dipetakan ke server itu. Nama domain yang diproksikan CDN dapat tetap digunakan oleh dashboard, sementara tujuan TCP SSH memakai endpoint OpenSSH yang disetujui. Host key tetap dipin oleh browser.
- Verifikasi kernel menjalankan pembatasan IP systemd untuk service relay. Jika fitur tersebut tidak tersedia, siapkan pembatasan egress yang setara sebelum aktivasi. Uji penolakan koneksi di luar endpoint yang diotorisasi.
- Verifikasi kapasitas dengan beban maksimum yang diharapkan pada VPS 4 GB dan satu scanner. Default aplikasi membatasi total delapan socket, satu sesi per pengguna, dan tiga per tenant. Tiap instance systemd membatasi tiga koneksi dengan `MemoryMax=12M`.

## Build pada maisarinalvin

Gunakan akun yang biasa membangun backend di VPS. Go 1.26 atau versi kompatibel harus tersedia di PATH. Jalankan dari sesi `maisarinalvin`.

```bash
cd /opt/kawalops
git fetch origin refs/heads/codex/17-browser-ssh-terminal
git worktree add --detach /opt/kawalops-release-17 FETCH_HEAD
cd /opt/kawalops-release-17
cargo build --release --locked --manifest-path backend/Cargo.toml
(
  cd frontend
  npm ci
  VITE_API_BASE_URL=https://api.kwo.neuracakrawira.asia npm run build:browser-ssh
)
```

Periksa lokasi layanan dengan `systemctl show kawalops-backend -p ExecStart -p EnvironmentFiles`. Contoh berikut memakai lokasi biner produksi bawaan. Cadangkan database sebelum restart. Gunakan prosedur migrasi produksi yang sudah berlaku melalui `DATABASE_MIGRATION_URL`.

```bash
sudo install -m0755 /opt/kawalops-release-17/backend/target/release/kawalops-backend \
  /opt/kawalops/backend/target/release/kawalops-backend.next &&
sudo mv -fT /opt/kawalops/backend/target/release/kawalops-backend.next \
  /opt/kawalops/backend/target/release/kawalops-backend &&
sudo systemctl restart kawalops-backend &&
curl -fsS --retry 5 --retry-connrefused https://api.kwo.neuracakrawira.asia/api/v1/health &&
sudo -u postgres psql -X -d kawalops -Atc \
  'SELECT version, success FROM _sqlx_migrations WHERE version = 20261210000024;'
```

Setelah API sehat dan migrasi mengembalikan `20261210000024|t`, gunakan `nginx -T` untuk memastikan root vhost dashboard. Contoh ini memakai `/var/www/kawalops`. Jika vhost aktif memakai `/opt/kawalops/frontend/dist`, sesuaikan nilai `webroot`. Agent Change 16 yang sudah aktif dapat dipakai untuk fitur ini. Pertahankan `AGENT_RELEASE_VERSION` produksi yang ada.

```bash
webroot=/var/www/kawalops
dist=/opt/kawalops-release-17/frontend/dist
sudo install -d "$webroot/assets" "$webroot/browser-ssh" &&
sudo cp -a "$dist/assets/." "$webroot/assets/" &&
sudo cp -a "$dist/browser-ssh/." "$webroot/browser-ssh/" &&
sudo install -m0644 "$dist/index.html" "$webroot/index.html.next" &&
sudo mv -fT "$webroot/index.html.next" "$webroot/index.html"
```

## Aktivasi relay dan host

1. Gunakan konfigurasi WebSocket API dan CSP untuk aset worker di `infra/nginx/kawalops.conf`. Pertahankan root SPA dan sertifikat produksi yang sudah terpasang. Pastikan worker memuat WASM sebagai `application/wasm` dan jalankan `nginx -t` sebelum reload.
2. Salin template `infra/systemd/kawalops-browser-ssh@.socket` dan `infra/systemd/kawalops-browser-ssh@.service` ke lokasi unit systemd pada Control Plane. Untuk setiap UUID aset yang disetujui, buat `/etc/kawalops/browser-ssh/<uuid>.env` milik root yang berisi `KAWALOPS_BROWSER_SSH_ADDRESS=<IP-publik>:<port>`. Tambahkan drop-in `IPAddressAllow=<IP-publik>` pada service instance yang sama. Gunakan `systemctl daemon-reload`, lalu aktifkan socket instance itu. Jaga direktori konfigurasi di bawah kendali admin host.
3. Di `/opt/kawalops/.env`, tetapkan `BROWSER_SSH_ENDPOINTS` ke JSON objek dengan UUID aset sebagai key. Setiap entri memuat `address` dan `host_key_fingerprint` yang sama dengan unit proxy dan profil OpenSSH host yang disetujui. Setelah verifikasi, ubah `BROWSER_SSH_ENABLED=true` dan restart backend.
4. Validasi pada aset staging dulu. Buka **Buka SSH**, daftarkan browser dengan MFA, lalu login memakai passphrase. Uji login, resize, salah passphrase, perubahan pin, logout, revoke perangkat, dan retirement. Penutupan terminal menutup koneksi SSH KawalOps. Status proses host memerlukan verifikasi terpisah.

## Bukti staging

Ubuntu 24.04 terisolasi memakai Chromium, TLS Nginx 1.24, biner rilis Rust, PostgreSQL 16, dan unit proxy systemd ke OpenSSH fixture. Tes mencakup registrasi perangkat dan retirement melalui API dengan MFA, passphrase salah, pin salah, login, PTY, resize, kehilangan transport, pemulihan slot, dan penutupan koneksi setelah arsip. Fixture memasok sertifikat OpenSSH pendek yang ditandatangani CA lokal untuk menggantikan laporan issuer agent. Pembersihan host oleh agent diuji sebelumnya secara terpisah pada Change 14 dan 16.

Slice dibatasi 4 GiB dan 4 CPU. Saat uji terminal dan retirement dijalankan dengan 900 MiB memori yang dicadangkan untuk simulasi anggaran satu scanner, slice mencapai puncak sekitar 1,03 GiB, backend rilis sekitar 22,2 MiB, dan tidak terjadi OOM. Pengukuran mencakup satu sesi terminal aktif pada satu waktu. Alamat jaringan produksi, beban banyak sesi, dan scanner dengan beban produksi tetap bagian verifikasi rollout.

## Rollback

Tetapkan `BROWSER_SSH_ENABLED=false`, restart backend, lalu hentikan socket dan service instance browser yang tidak lagi digunakan. Periksa bahwa dialog browser berhenti tersedia dan alur aplikasi penghubung lokal tetap tersedia. Agent, izin OpenSSH host, dan bukti kepemilikan domain mengikuti alurnya masing-masing.

Rujukan isolasi relay [systemd-socket-proxyd](https://www.freedesktop.org/software/systemd/man/latest/systemd-socket-proxyd.html).
