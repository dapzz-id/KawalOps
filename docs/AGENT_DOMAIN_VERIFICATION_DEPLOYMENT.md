# Verifikasi kelompok domain melalui agent

Panduan ini memakai dashboard `https://kawalops.neuracakrawira.asia` dan API `https://api.kwo.neuracakrawira.asia`. Change 15 menambah migrasi `20261210000025`. Backend, dashboard, installer dan biner agent untuk update ini dibangun dari commit rilis yang sama. Awalan Cloudflare R2 memakai 12 karakter pertama commit.

## Build dan publikasi di maisarinalvin

Pastikan prosedur backup database telah selesai dan tersedia Rust, Node, Go 1.26+, target musl, serta akses tulis ke bucket R2 privat. Build dashboard ini menyertakan terminal browser Change 17.

```bash
set -e
test "$(hostname -s)" = maisarinalvin
cd /opt/kawalops
git fetch origin refs/heads/codex/15-agent-domain-verification
git worktree add --detach /opt/kawalops-release-15 FETCH_HEAD
cd /opt/kawalops-release-15
release=$(git rev-parse --short=12 HEAD)
target=x86_64-unknown-linux-musl
cargo build --locked --release -j 2 --manifest-path backend/Cargo.toml
(cd frontend && npm ci && VITE_API_BASE_URL=https://api.kwo.neuracakrawira.asia npm run build:browser-ssh)
cargo build --locked --release -j 2 --manifest-path agent/Cargo.toml --target "$target"

umask 077
release_dir=$(mktemp -d)
mkdir -p "$release_dir/$target"
cp agent/installer/install-kawalops-agent.sh "$release_dir/"
cp "agent/target/$target/release/kawalops-agent" "$release_dir/$target/"
(
  cd "$release_dir/$target"
  sha256sum kawalops-agent > kawalops-agent.sha256
  openssl pkeyutl -sign -rawin -inkey /root/kawalops-release-keys/release-ed25519-private.pem \
    -in kawalops-agent -out kawalops-agent.sig
  openssl pkeyutl -verify -rawin -pubin \
    -inkey /root/kawalops-release-keys/release-ed25519-public.pem \
    -in kawalops-agent -sigfile kawalops-agent.sig
)
printf 'Folder untuk upload %s\nPrefix R2 agent-releases/%s/\n' "$release_dir" "$release"
```

Untuk agent ARM64, ulangi build dan proses tanda tangan dengan target `aarch64-unknown-linux-musl`. Unggah hanya installer, biner, checksum dan tanda tangan. Simpan installer sebagai `agent-releases/<release>/install-kawalops-agent.sh`. Tempatkan tiga berkas per arsitektur di `agent-releases/<release>/<target>/`. Jika AWS CLI sudah memakai profil tulis R2 yang benar dan `R2_ENDPOINT` berisi endpoint S3 R2 akun produksi, jalankan perintah berikut di shell yang sama.

```bash
: "${R2_ENDPOINT:?Setel endpoint S3 R2 produksi}"
aws --endpoint-url "$R2_ENDPOINT" s3 cp "$release_dir/" \
  "s3://kawalops-prod/agent-releases/$release/" --recursive
aws --endpoint-url "$R2_ENDPOINT" s3 ls "s3://kawalops-prod/agent-releases/$release/" --recursive
```

Cocokkan objek R2 sebelum mengubah `AGENT_RELEASE_VERSION`. Installer dan biner harus berasal dari commit yang sama.

## Aktifkan backend dan dashboard

Periksa `ExecStart` dan `EnvironmentFiles` dengan `systemctl show kawalops-backend -p ExecStart -p EnvironmentFiles`. Jalankan contoh berikut setelah path tersebut cocok dengan instalasi. Prosedur startup backend harus punya akses migrasi SQLx yang sudah berlaku pada VPS.

```bash
set -e
test "$(hostname -s)" = maisarinalvin
cd /opt/kawalops-release-15
release=$(git rev-parse --short=12 HEAD)
dst=/opt/kawalops/backend/target/release/kawalops-backend
sudo cp -a "$dst" "$dst.before-$release"
sudo install -m0755 backend/target/release/kawalops-backend "$dst.next"
sudo sed -i "s/^AGENT_RELEASE_VERSION=.*/AGENT_RELEASE_VERSION=$release/" /opt/kawalops/.env
sudo grep -qx "AGENT_RELEASE_VERSION=$release" /opt/kawalops/.env
sudo mv -fT "$dst.next" "$dst"
sudo systemctl restart kawalops-backend
curl -fsS --retry 5 --retry-connrefused https://api.kwo.neuracakrawira.asia/api/v1/health
sudo -u postgres psql -X -d kawalops -Atc \
  'SELECT version, success FROM _sqlx_migrations WHERE version = 20261210000025;'
```

Setelah migrasi menampilkan `20261210000025|t`, publikasikan dashboard sesuai root vhost aktif. Ikuti urutan salin aset, worker lalu index di [panduan Change 17](BROWSER_SSH_DEPLOYMENT.md). Selesaikan konfigurasi relay Change 17 apabila terminal browser akan diaktifkan.

## Perbarui agent dan aktifkan jalur bukti di akarvana

Dari dashboard produksi, buka detail server dan salin perintah **Update Agent & Siapkan Domain** yang baru. Pilih **Lewati pengaturan origin** jika hanya memperbarui agent untuk verifikasi kepemilikan. Opsi origin pada dialog update menyiapkan remediasi header Nginx. Jalankan perintah di `akarvana` dan pastikan `systemctl is-active kawalops-agent` menampilkan `active`.

Siapkan direktori publik khusus milik agent dan drop-in systemd satu kali. Jalankan saat sudah masuk ke `akarvana`.

```bash
set -e
test "$(hostname -s)" = akarvana
sudo install -d -o kawalops-agent -g kawalops-agent -m 0755 /var/lib/kawalops-domain-proof
sudo install -d -m 0755 /etc/systemd/system/kawalops-agent.service.d
printf '[Service]\nReadWritePaths=/var/lib/kawalops-domain-proof\n' |
  sudo tee /etc/systemd/system/kawalops-agent.service.d/55-kawalops-domain-proof.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart kawalops-agent
systemctl is-active kawalops-agent
```

### Nginx

Tambahkan blok di bawah ke setiap konfigurasi `server { ... }` HTTPS yang secara eksplisit diizinkan admin untuk verifikasi. Untuk `dev.kreavana.com`, gunakan blok listener 443 dengan `server_name` yang sesuai. Virtual host yang berbagi blok dapat memakai satu blok berikut jika semua nama dalam blok itu diizinkan. Pastikan aturan regex atau reverse proxy yang lebih umum melewatkan jalur ini.

```nginx
location ~ "^/\.well-known/kawalops-agent-proof/(?<kwo_domain_proof>[a-f0-9]{32})$" {
    alias /var/lib/kawalops-domain-proof/$host/$kwo_domain_proof;
    default_type text/plain;
    disable_symlinks on;
    add_header Cache-Control "no-store" always;
}
```

Jalankan `sudo nginx -t && sudo systemctl reload nginx`. [Dokumentasi alias Nginx](https://nginx.org/en/docs/http/ngx_http_core_module.html#alias)

### Apache

Contoh untuk satu `VirtualHost` HTTPS dengan `ServerName dev.kreavana.com`. Gunakan nama masing-masing pada konfigurasi virtual host. Siapkan direktori hostname sebagai `kawalops-agent` dengan mode 0755 bila dibutuhkan oleh validasi konfigurasi lokal. Bila ada `ProxyPass /`, letakkan pengecualian `ProxyPass /.well-known/kawalops-agent-proof/ !` lebih dulu di virtual host tersebut.

```apache
AliasMatch "^/\.well-known/kawalops-agent-proof/([a-f0-9]{32})$" "/var/lib/kawalops-domain-proof/dev.kreavana.com/$1"
<Directory "/var/lib/kawalops-domain-proof/dev.kreavana.com">
    Options -Indexes -ExecCGI -FollowSymLinks -SymLinksIfOwnerMatch
    AllowOverride None
    Require all granted
</Directory>
```

Jalankan `sudo apachectl configtest && sudo systemctl reload apache2` pada Ubuntu/Debian. [Dokumentasi AliasMatch Apache](https://httpd.apache.org/docs/current/mod/mod_alias.html#aliasmatch)

Jika hostname melalui CDN, teruskan `/.well-known/kawalops-agent-proof/*` ke virtual host asal yang sesuai. Lewatkan cache, redirect, autentikasi edge dan rewrite untuk jalur itu. Backend hanya menerima HTTPS port 443 dengan sertifikat valid dan respons bukti yang tepat.

## Verifikasi dan rollback

Tunggu heartbeat, pilih domain di panel inventaris server, lalu klik **Impor dan verifikasi via agent**. Untuk memberi waktu pada agent, hasil pertama dapat muncul setelah beberapa heartbeat. Domain yang lulus bisa dipilih pada **Pemindaian Web & API**. Domain dengan pembuktian HTTPS yang gagal bisa dicoba ulang setelah routing diperbaiki atau diverifikasi lewat metode DNS TXT atau HTTP yang sudah tersedia.

Backend memeriksa ulang bukti sebelum antre dan saat pekerjaan mulai. Bukti diperbarui otomatis selama inventaris dan kesiapan agent tetap cocok. Pencabutan agent, pengarsipan server, perubahan konfigurasi yang relevan, kegagalan jalur publik, dan kedaluwarsa membuat bukti agent kehilangan kelayakan.

Untuk rollback fitur, hapus blok bukti dari virtual host lalu uji dan reload server web. Hapus drop-in bukti dan restart agent agar readiness dimatikan. Untuk rollback release agent, kembalikan `AGENT_RELEASE_VERSION` ke prefix yang sudah diverifikasi dan buat perintah update baru dari dashboard. Jika deployment control plane perlu di-rollback, kembalikan backend dan build dashboard secara berpasangan. Biarkan migrasi aditif tetap terpasang dan gunakan backup database sesuai prosedur pemulihan VPS jika diperlukan.
