# Remediasi Domain dan Akses SSH

## VPS Control Plane KawalOps

1. Siapkan private seed Ed25519 32 byte dalam format hex pada konfigurasi terlindungi backend `REMEDIATION_ED25519_SEED_HEX`. Pertahankan seed yang masih aktif jika agent lama sudah memercayainya. Seed disimpan di Control Plane.
2. Publikasikan installer dan biner agent Linux bertanda tangan untuk versi yang sama ke R2. Setel `AGENT_RELEASE_VERSION` ke versi tersebut. Gunakan key rilis yang terpisah dari signer remediasi.
3. Terapkan migrasi `20261209000018_agent_access_and_domain_remediation.sql` melalui proses migrasi backend. Rilis backend dan SPA sebelum memperbarui agent. Pastikan perintah enrollment dari dashboard menampilkan fingerprint.
4. Jalankan perintah enrollment baru di host tujuan. Installer memasang pin key dan menunggu konfirmasi mTLS. Paket Lite dapat menyiapkan key sambil menjalankan agent readonly. Setelah upgrade, panel temuan menampilkan kelayakan paket, mode host, dan kesiapan key.

## Host Linux yang Melayani Domain

### Gunakan perintah dari dashboard

Pada pendaftaran agent, pilih **Siapkan origin Nginx saat menjalankan perintah** dan pilih domain HTTPS terverifikasi. Untuk agent yang sudah terdaftar, buka detail Server dan pilih **Update Agent & Siapkan Domain**. Salin perintah yang dihasilkan dan jalankan di terminal server tujuan. Rilis installer dan biner di R2 harus berasal dari revisi yang sama dengan dukungan kedua perintah ini.

Installer memverifikasi tanda tangan biner. Perintah update memeriksa identitas mTLS yang sudah ada dan mempertahankan mode serta unit lokal. Setelah agent siap, installer mencari satu blok HTTPS khusus hostname yang dipilih. Setup otomatis mendukung deklarasi `server_name hostname;` pada baris tersendiri dan konfigurasi aktif di bawah `/etc/nginx`. Installer menampilkan berkas yang akan diubah dan meminta Anda mengetik **ya** di terminal. Jika ruang lingkup ambigu atau validasi Nginx gagal, cek konfigurasi dengan langkah manual di bawah. Setelah origin dilaporkan lewat heartbeat, pilih **Hubungkan origin** di panel temuan. Aktifkan mode remediasi secara lokal bila siap menjalankan perbaikan.

### Agent lama dan rotasi

Perbarui biner melalui rilis yang sudah diverifikasi. Ambil public key remediasi dan fingerprint dari metadata enrollment di dashboard terautentikasi. Fingerprint adalah SHA-256 dari 64 karakter hex huruf kecil tanpa newline. Verifikasi dengan `printf '%s' "$PUBLIC_KEY" | sha256sum`.

Pasang `KAWALOPS_AGENT_REMEDIATION_PUBKEY=<public key hex>` secara atomik di berkas root-owned `/etc/kawalops-agent/remediation-public.env` dengan mode `0600`. Tambahkan `EnvironmentFile=/etc/kawalops-agent/remediation-public.env` melalui drop-in systemd bila unit lama belum memuatnya. Untuk rotasi, jeda remediasi dengan mengembalikan agent terkait ke `--mode=readonly`, ganti signer Control Plane serta pin lokal, lalu cek kecocokan key melalui heartbeat. Hapus variabel key lama dari konfigurasi lokal setelah pin baru terpasang.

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

## Panel SSH

Ambil fingerprint public host key lewat akses server yang telah dipercaya. Contoh untuk host key Ed25519:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Saat enrollment atau di detail Server, isi alamat jaringan, port, nama pengguna, fingerprint host key, passphrase panel baru, dan MFA. Operator harus dapat mencapai host melalui jalur yang diizinkan seperti VPN. Pada klien SSH, cocokkan fingerprint dengan yang ditampilkan di panel. Siapkan trust host key di `known_hosts` sebelum memakai perintah OpenSSH yang ditampilkan. Pencabutan profil KawalOps menghapus akses profil di dashboard. Pencabutan login SSH dilakukan dengan mengelola akun dan key di server.
