# Deployment SSH Terkelola dan Uninstall

Rilis gabungan Change 14 dan Change 16 memakai dashboard `https://kawalops.neuracakrawira.asia` dan backend `https://api.kwo.neuracakrawira.asia`. Frontend tetap mengarah ke backend produksi. Domain dan DNS yang ada tetap berlaku.

## Persiapan pada maisarinalvin

Gunakan SHA rilis yang diberikan saat push. Worktree build menjaga biner layanan yang sedang berjalan dari perubahan selama kompilasi. Contoh memakai `x86_64-unknown-linux-musl`. Jika `uname -m` di target menunjukkan `aarch64`, bangun dan unggah target `aarch64-unknown-linux-musl`.

```bash
cd /opt/kawalops
git fetch origin codex/16-managed-ssh-access
git worktree add --detach /opt/kawalops-managed-release FETCH_HEAD
cd /opt/kawalops-managed-release
release=$(git rev-parse --short=12 HEAD)
target=x86_64-unknown-linux-musl
printf 'Revisi rilis: %s\n' "$release"

(cd backend && cargo build --release --locked) &&
(cd frontend && npm ci && VITE_API_BASE_URL=https://api.kwo.neuracakrawira.asia npm run build) &&
(cd agent && cargo build --release --locked --target "$target")
```

Cetak revisi dan cocokkan dengan commit rilis sebelum lanjut. Siapkan artefak sementara dan tanda tangani memakai key rilis Ed25519 yang sudah dipin. Key rilis dan key remediasi tetap memakai konfigurasi yang sebelumnya aktif.

```bash
release_dir=$(mktemp -d)
mkdir -p "$release_dir/$target"
cp agent/installer/install-kawalops-agent.sh "$release_dir/"
cp "agent/target/$target/release/kawalops-agent" "$release_dir/$target/"

(
  cd "$release_dir/$target" &&
  sha256sum kawalops-agent > kawalops-agent.sha256 &&
  openssl pkeyutl -sign -rawin \
    -inkey /root/kawalops-release-keys/release-ed25519-private.pem \
    -in kawalops-agent -out kawalops-agent.sig &&
  openssl pkeyutl -verify -rawin -pubin \
    -inkey /root/kawalops-release-keys/release-ed25519-public.pem \
    -in kawalops-agent -sigfile kawalops-agent.sig
)
printf 'Folder artefak: %s\nPrefix R2: agent-releases/%s/\n' "$release_dir" "$release"
```

Unggah empat berkas ke bucket privat R2 dengan installer di `agent-releases/<release>/install-kawalops-agent.sh` dan biner, checksum serta signature di `agent-releases/<release>/<target>/`. Pakai prefix baru. Periksa objek tersedia untuk arsitektur target sebelum backend menghasilkan perintah update.

## Aktivasi Control Plane produksi

1. Pastikan prosedur backup database produksi sudah dijalankan. Periksa path runtime dengan `systemctl show kawalops-backend -p ExecStart -p EnvironmentFiles` dan root dashboard pada vhost Nginx aktif.
2. Ubah hanya `AGENT_RELEASE_VERSION` di `/opt/kawalops/.env` menjadi nilai `$release`. Cocokkan bahwa `DATABASE_MIGRATION_URL` sudah dikonfigurasi untuk startup atau gunakan prosedur migrasi SQLx yang berlaku. Jangan menampilkan nilai connection string.
3. Pasang biner hasil build ke path `ExecStart` yang sudah diverifikasi. Contoh jika path sama dengan unit bawaan repositori:

```bash
src=/opt/kawalops-managed-release/backend/target/release/kawalops-backend
dst=/opt/kawalops/backend/target/release/kawalops-backend
sudo install -m0755 "$src" "$dst.next" &&
sudo mv -fT "$dst.next" "$dst" &&
sudo systemctl restart kawalops-backend

curl -fsS --retry 5 --retry-connrefused \
  https://api.kwo.neuracakrawira.asia/api/v1/health
sudo -u postgres psql -d kawalops -Atc \
  'SELECT version, success FROM _sqlx_migrations WHERE version IN (20261209000020,20261209000021,20261209000022,20261210000023) ORDER BY version;'
```

4. Setelah health `healthy` dan empat migrasi sukses, publikasikan build frontend. Contoh jika vhost aktif memakai `/opt/kawalops/frontend/dist`. Salin aset dahulu lalu indeks. Ganti `webroot` bila Nginx aktif menunjuk lokasi lain.

```bash
webroot=/opt/kawalops/frontend/dist
build=/opt/kawalops-managed-release/frontend/dist
sudo install -d "$webroot/assets" &&
sudo cp -a "$build/assets/." "$webroot/assets/" &&
sudo install -m0644 "$build/index.html" "$webroot/index.html.next" &&
sudo mv -fT "$webroot/index.html.next" "$webroot/index.html"
```

Jika startup gagal karena migrasi, tahan publikasi frontend dan cek `journalctl -u kawalops-backend -n 80 --no-pager`. Backend lama yang tidak membawa migrasi baru bisa ditolak SQLx setelah perubahan skema. Ikuti prosedur pemulihan database atau rilis perbaikan sebelum mengembalikan biner lama.

## Update akarvana dan verifikasi

1. Pertahankan satu sesi SSH admin yang sudah terbuka. Dari dashboard produksi buka **Server → akarvana → Update Agent & Siapkan Domain**. Centang **Siapkan penerbit SSH terkelola**. Hasilkan perintah baru setelah prefix R2 aktif. Untuk update agent dan SSH saja, kosongkan opsi origin Nginx.
2. Tempel perintah di VPS `akarvana`. Untuk menyiapkan SSH terkelola, ketik `ya` saat diminta mengizinkan uninstall dari dashboard dengan MFA. Tekan Enter pada prompt akun dan port untuk memakai `kawalops` dan `22`, kemudian konfirmasi otorisasi SSH. Gunakan port lain jika OpenSSH sudah mendengarkan pada port tersebut. Installer membuat akun default jika diperlukan, dengan password terkunci dan tanpa pemberian sudo. Akun yang sudah ada dipertahankan saat uninstall.
3. Verifikasi `sudo nginx -t` bila origin dipersiapkan, `sudo /usr/sbin/sshd -t`, dan `systemctl is-active kawalops-agent kawalops-ssh-issuer.socket`. Uji koneksi admin baru sebelum menutup sesi lama.
4. Di dashboard pilih **Tambah perangkat**. Setelah import profil pertama di aplikasi penghubung Windows, gunakan **Siapkan koneksi SSH → Buka SSH**. Langkah registrasi aplikasi ada di [panduan staging](MANAGED_SSH_STAGING.md).
5. Uji tombol **Arsipkan → Uninstall & Arsipkan** pada aset yang siap dilepas. Status **selesai** hanya muncul setelah laporan host. Host offline, instalasi lama tanpa manifest, atau file yang telah diubah secara manual dapat memerlukan pembersihan admin. Jika Nginx masih memakai include KawalOps, tinjau sisa berkas web secara lokal agar header aktif tetap tersedia. Konfirmasi pencabutan menutup penerbitan SSH baru. Tutup sesi SSH pada akun yang dibuat installer sebelum menguji uninstall. Jika akun itu masih dipakai proses lokal, pencabutan trust SSH tetap berjalan dan penghapusan akun dapat memerlukan penanganan admin. Akses dan key milik pelanggan tetap berada pada konfigurasi OpenSSH mereka.
