# Remediasi Domain dan Akses SSH

## VPS Control Plane KawalOps

1. Siapkan private seed Ed25519 32 byte dalam format hex pada konfigurasi terlindungi backend `REMEDIATION_ED25519_SEED_HEX`. Pertahankan seed yang masih aktif jika agent lama sudah memercayainya. Seed disimpan di Control Plane.
2. Publikasikan installer dan biner agent Linux bertanda tangan untuk versi yang sama ke R2. Setel `AGENT_RELEASE_VERSION` ke versi tersebut. Gunakan key rilis yang terpisah dari signer remediasi.
3. Terapkan migrasi `20261209000018_agent_access_and_domain_remediation.sql` dan `20261209000019_agent_enrollment_ssh_and_execution.sql` melalui proses migrasi backend. Rilis backend dan SPA sebelum memperbarui agent. Pastikan rilis di R2 seversi dan perintah enrollment memuat fingerprint public key remediasi.
4. Jalankan perintah enrollment baru di host tujuan. Installer memasang pin key dan menunggu konfirmasi mTLS. Paket Lite dapat menyiapkan key sambil menjalankan agent readonly. Setelah upgrade, panel temuan menampilkan kelayakan paket, mode host, dan kesiapan key.

## Host Linux yang Melayani Domain

### Gunakan perintah dari dashboard

Pada pendaftaran agent, pilih **Siapkan origin Nginx saat menjalankan perintah** dan pilih domain HTTPS terverifikasi. Untuk agent yang sudah terdaftar, buka detail Server dan pilih **Update Agent & Siapkan Domain**. Salin perintah yang dihasilkan dan jalankan di terminal server tujuan. Rilis installer dan biner di R2 harus berasal dari revisi yang sama dengan dukungan kedua perintah ini.

Installer memverifikasi tanda tangan biner. Perintah update memeriksa identitas mTLS yang sudah ada dan mempertahankan mode serta unit lokal. Setelah agent siap, installer mencari satu blok HTTPS khusus hostname yang dipilih. Setup otomatis mendukung deklarasi `server_name hostname;` pada baris tersendiri dan konfigurasi aktif di bawah `/etc/nginx`. Include standar Certbot `/etc/letsencrypt/options-ssl-nginx.conf` didukung sebagai berkas milik root yang dibaca saja dan berisi directive TLS standar. Pertahankan include asli agar Certbot tetap mengelolanya. Installer menampilkan berkas yang akan diubah dan meminta Anda mengetik **ya** di terminal. Jika ruang lingkup ambigu atau validasi Nginx gagal, cek konfigurasi dengan langkah manual di bawah. Setelah origin dilaporkan lewat heartbeat, pilih **Hubungkan origin** di panel temuan. Aktifkan mode remediasi secara lokal bila siap menjalankan perbaikan.

### Agent lama dan rotasi

Perbarui biner melalui rilis yang sudah diverifikasi. Ambil public key remediasi dan fingerprint dari metadata enrollment di dashboard terautentikasi. Fingerprint adalah SHA-256 dari 64 karakter hex huruf kecil tanpa newline. Verifikasi dengan `printf '%s' "$PUBLIC_KEY" | sha256sum`.

Pasang `KAWALOPS_AGENT_REMEDIATION_PUBKEY=<public key hex>` secara atomik di berkas root-owned `/etc/kawalops-agent/remediation-public.env` dengan mode `0600`. Tambahkan `EnvironmentFile=/etc/kawalops-agent/remediation-public.env` melalui drop-in systemd bila unit lama belum memuatnya. Untuk rotasi, jeda remediasi dengan mengembalikan agent terkait ke `--mode=readonly`, ganti signer Control Plane serta pin lokal, lalu cek kecocokan key melalui heartbeat. Hapus variabel key lama dari konfigurasi lokal setelah pin baru terpasang.

## Arsipkan Server dan lepas agent

Pada Control Plane `maisarinalvin`, terapkan migrasi `20261209000020_retire_agent_and_archive_server.sql` lewat deployment backend, perbarui SPA, dan terbitkan installer serta biner agent bertanda tangan dari revisi yang sama di R2. Setel `AGENT_RELEASE_VERSION` ke prefix yang sudah terisi lengkap. Pertahankan pin Ed25519 yang cocok dengan signer aktif.

Di VPS tujuan, jalankan perintah enroll atau update dari dashboard. Saat terminal menampilkan **Izinkan uninstall agent dari dashboard dengan MFA?**, ketik **ya** untuk memasang helper systemd dan izin Polkit lokal. Setelah heartbeat berikutnya, operator dengan izin **agent.revoke** dan **asset.delete** dapat membuka **Server → Arsipkan**, pilih **Uninstall & Arsipkan**, lalu masukkan kode MFA baru. Lakukan verifikasi pertama pada host staging yang terpisah. Pencabutan berlaku pada akses KawalOps. Koneksi OpenSSH yang sudah dibuka dari perangkat operator tetap dikendalikan oleh server SSH.

Detail server menampilkan hasil pembersihan hingga 15 menit. **Cabut Akses Sekarang** menutup jendela itu segera. Jika host melewati jendela dalam keadaan offline, tidak memberi izin lokal, atau belum mengirim hasil, periksa VPS melalui akses admin biasa. Cek layanan dan jejak lokal tanpa menampilkan isi berkas lingkungan atau identitas mTLS.

```bash
sudo systemctl status kawalops-agent.service kawalops-agent-retirement.service --no-pager
sudo journalctl -u kawalops-agent-retirement.service -n 50 --no-pager
sudo ls -ld /usr/local/bin/kawalops-agent /etc/kawalops-agent /var/lib/kawalops-agent
```

Jika agent masih aktif, hentikan dengan `sudo systemctl disable --now kawalops-agent.service`. Tinjau unit dan drop-in agent, aturan Polkit, state agent, dan biner di atas sebelum menghapus komponen yang dimiliki instalasi KawalOps. Untuk Nginx, pertahankan hardening yang aktif dengan memindahkan directive ke konfigurasi pelanggan dan mengubah rujukan include yang sesuai. Simpan salinan konfigurasi, jalankan `sudo nginx -t`, lalu reload hanya jika lolos. Pulihkan salinan jika validasi gagal. Simpan riwayat arsip dan audit di Control Plane.

### Otorisasi virtual host

1. Verifikasi bahwa unit Nginx menggunakan konfigurasi default `/etc/nginx/nginx.conf`. Buat direktori `/etc/nginx/kawalops-managed` milik `root:kawalops-agent` dengan mode `0750`. Buat berkas `akarvana.com.conf` di direktori tersebut dengan pemilik yang sama, mode `0640`, dan isi persis `# KawalOps managed clickjacking defense` dan newline.
2. Tambahkan `include /etc/nginx/kawalops-managed/akarvana.com.conf;` langsung di dalam satu blok HTTPS `server` dengan `server_name akarvana.com;`. Origin harus melayani HTTPS melalui loopback dengan nama tersebut dan sertifikat yang dipercaya agen. Contoh pemeriksaan untuk port 443:

   ```bash
   curl --resolve akarvana.com:443:127.0.0.1 -fsS -D - -o /dev/null https://akarvana.com/
   ```

   Agent menolak alias pada blok yang sama, include berulang, pewarisan header yang ambigu, dan CSP yang sudah memiliki kebijakan framing. Header CSP lain diperiksa sebelum dan sesudah reload.
3. Tambahkan baris `akarvana.com 443` ke `/etc/kawalops-agent/nginx-hosts.conf` dengan pemilik root, mode `0640`, dan grup layanan agent. Jalankan `sudo nginx -t` dan, jika lulus, `sudo systemctl reload nginx`.
4. Saat siap opt-in, pasang template `agent/installer/kawalops-nginx-validate.service` ke `/etc/systemd/system/` dan `agent/installer/kawalops-nginx-remediation.rules` ke `/etc/polkit-1/rules.d/50-kawalops-nginx-remediation.rules` sebagai root. Aturan Polkit memberi akun agent izin menjalankan uji sintaks tetap dan reload unit Nginx. Beri grup layanan akses tulis pada direktori terkelola saja dengan `sudo chmod 0770 /etc/nginx/kawalops-managed`.
5. Di drop-in lokal, kosongkan assignment `ExecStart=` lalu isi `ExecStart=/usr/local/bin/kawalops-agent --mode=remediate-allowlisted`. Tambahkan `ReadWritePaths=/etc/nginx/kawalops-managed` dan pertahankan sandbox systemd serta batas 30 MB. Jalankan `sudo systemctl daemon-reload` dan `sudo systemctl restart kawalops-agent`. Untuk menonaktifkan, cabut aturan Polkit, kembalikan direktori terkelola ke mode `0750`, hapus pengecualian tulis drop-in, dan kembalikan `--mode=readonly` sebelum reload unit dan restart agent.
6. Di **Inspect → Perbaikan clickjacking**, hubungkan origin dengan MFA, pilih kebijakan iframe, lalu setujui perbaikan dengan kode MFA baru. Setelah origin berhasil, jalankan pemindaian web ulang. Periksa hasil URL publik sebelum menyelesaikan triage. Bila CDN mengubah header, tinjau aturan respons CDN.

### Izin lokal dan mode dashboard

Installer enrollment baru menawarkan izin lokal Nginx setelah agent terpasang pada host dengan Nginx aktif. Konfirmasi `ya` memasang unit validasi dan aturan Polkit terbatas, memberi hak tulis pada direktori snippet Nginx, dan menjalankan agent dalam mode allowlisted. Tanpa konfirmasi itu, layanan tetap dalam mode runtime readonly. Perintah update mempertahankan izin dan mode lokal yang sudah ada.

Di detail Server, dashboard tetap **Read Only** sampai operator berizin mengaktifkan **Execute** dengan MFA. Toggle memerlukan agent aktif dengan izin lokal, fingerprint remediasi yang cocok, dan paket Standar atau lebih tinggi. Mematikan toggle atau turun paket membatalkan job yang masih menunggu pengiriman. Persetujuan baru diperlukan setelah paket kembali memenuhi syarat. Akses klien SSH mengikuti akun dan izin SSH host.

## Panel SSH

Saat enrollment dari web, buat passphrase panel dan masukkan kode MFA baru. Installer menanyakan akun SSH lokal dan port. Siapkan OpenSSH dengan key Ed25519 dan listener loopback pada port tersebut sebelum menjalankan perintah. Installer menghitung fingerprint public host key dan mencocokkannya dengan key yang disajikan layanan SSH lokal. Agent melaporkan akun, port, dan fingerprint melalui heartbeat mTLS untuk menyelesaikan profil. Passphrase tetap diverifikasi oleh KawalOps dan kredensial OS tetap dikelola di server.

Untuk agent lama atau profil yang membutuhkan penyesuaian, atur profil dari detail Server.

Ambil fingerprint public host key lewat akses server yang telah dipercaya. Contoh untuk host key Ed25519:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Saat enrollment atau di detail Server, isi alamat jaringan, port, nama pengguna, fingerprint host key, passphrase panel baru, dan MFA. Operator harus dapat mencapai host melalui jalur yang diizinkan seperti VPN. Pada klien SSH, cocokkan fingerprint dengan yang ditampilkan di panel. Siapkan trust host key di `known_hosts` sebelum memakai perintah OpenSSH yang ditampilkan. Pencabutan profil KawalOps menghapus akses profil di dashboard. Pencabutan login SSH dilakukan dengan mengelola akun dan key di server.
