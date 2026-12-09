# Design

## Context

`FindingDetailDrawer.tsx` meminta agent berdasarkan aset temuan. `remediation_controller.rs` menyimpan `remediation_jobs.asset_id` sebagai aset server dan saat ini mensyaratkan temuan berasal dari aset yang sama. `external_scanner_service.rs` melaporkan clickjacking berdasarkan header respons. Playbook `nginx.headers` saat ini menulis snippet bersama, dan `agent_controller.rs` mengirim public key verifikasi rilis dalam perintah instalasi. Agent menerima public key remediasi melalui `KAWALOPS_AGENT_REMEDIATION_PUBKEY`.

## Goals / Non-Goals

**Goals**

- Target perbaikan terikat ke virtual host domain, diverifikasi lokal dan dari URL publik.
- Key verifikasi siap sejak instalasi pertama dan opt-in remediasi dilakukan oleh administrator host.
- Panel SSH menggunakan koneksi langsung melalui klien operator.

**Non-Goals**

- Terminal web, relay/tunnel SSH, penyimpanan kredensial login SSH, dan eksekusi shell melalui agent.
- Perbaikan otomatis untuk CDN, rewrite Nginx umum, konfigurasi framing bebas, dan perubahan aplikasi Flutter.

## Decisions

1. **Relasi target yang dapat dicabut.** Persetujuan hanya menerima identitas temuan dan target yang dipilih dari hasil backend. Operator berizin menghubungkan aset Domain yang kepemilikannya terverifikasi dengan server di tenant yang sama. Operator host mengizinkan virtual host spesifik di konfigurasi lokal dan agent mengonfirmasi hostname serta versi pengikatan melalui heartbeat mTLS. Satu domain bisa punya beberapa origin yang diotorisasi. Job mengikat satu origin per aksi. Pengikatan lama, sertifikat dicabut, atau laporan agent yang tidak segar menggagalkan persetujuan. Simpan aset server sebagai target job, ID temuan sebagai referensi Domain, dan terapkan RLS serta relasi skema yang konsisten dengan kedua aset. Gunakan identitas rule yang stabil. Data lama dengan judul saja memerlukan pemindaian ulang bila rule asal tidak bisa dipastikan dari metadata tepercaya.
2. **Parameter Nginx bertipe dan terikat ke target.** Tambahkan varian parameter clickjacking pada `nginx.headers` tanpa menghapus kompatibilitas job server yang ada. Administrator host mengotorisasi lokasi include yang terbatas pada satu virtual host. Dashboard menampilkan hostname, agent, dan pilihan `DENY` atau `SAMEORIGIN` sebelum konfirmasi. Agent memilih lokasi dari konfigurasi lokal, memeriksa kesesuaian `server_name`, keamanan path, cakupan pewarisan `add_header`, dan konflik CSP. Jika konfigurasi tidak dapat dipastikan aman, hentikan sebelum menulis. Pangkas hak tulis systemd ke jalur yang perlu dikelola dan gunakan jalur reload lokal yang dibatasi. Gunakan snapshot, penulisan atomik, penguncian perubahan Nginx per host, `nginx -t`, dan pemeriksaan respons origin dengan hostname yang benar. Verifikasi efektif melalui jalur pemindai HTTPS yang sudah melakukan pemeriksaan kepemilikan, redirect dan SSRF. Laporan status publik berdiri terpisah dari triage.
3. **Kepercayaan provisioning.** Derivasikan public key dari signing key backend dan tampilkan fingerprint pada metadata installer dari dashboard yang terautentikasi. Instalasi lokal memeriksa fingerprint yang diterima dari dashboard, memvalidasi rilis agent dengan trust rilis yang terpisah, menulis konfigurasi public key secara atomik, dan mempertahankan sandbox readonly. Upaya ulang dengan fingerprint yang sama idempoten. Instalasi ulang dengan pin berbeda berhenti. Runbook memuat provisioning untuk agent lama, urutan rotasi key, dan opt-in lokal berikut validasi izin serta cara kembali ke readonly. Heartbeat hanya melaporkan status key dan fingerprint.
4. **Panel SSH dengan autentikasi terpisah.** Administrator mendaftarkan profil koneksi yang terikat ke aset. Backend memvalidasi format host, port dan username sebelum menampilkan profil atau membuat URI. UI meminta MFA dan passphrase baru untuk akses yang disiapkan saat pendaftaran, lalu memverifikasi lagi setiap kali membuka profil. Gunakan kebijakan hash Argon2id akun di `auth_service.rs`, salt per verifier, batas percobaan sebelum hashing, dan pembatasan pekerjaan hashing paralel agar backend tetap di bawah 256 MB. Hapus akses panel saat profil atau agent dicabut dan evaluasi otorisasi setiap kali membuka. Browser hanya membuka handler SSH yang terdaftar atas tindakan operator atau menyediakan detail untuk klien lokal. Halaman menjelaskan bahwa izin SSH ditentukan oleh host. Menghapus profil KawalOps mencabut akses profil melalui dashboard. Pencabutan login SSH dilakukan melalui admin host.
5. **Konfirmasi backend dan audit.** Persetujuan job dan pembukaan profil menunggu respons otoritatif. Audit merekam aktor, tenant, target dan hasil. Redaksi DLP tetap berlaku pada hasil job. Key material privat, passphrase mentah, serta output sesi SSH berada di luar audit dan telemetri.

## Risks / Trade-offs

- CDN dan reverse proxy lain dapat mengubah header publik. Dashboard menampilkan kegagalan verifikasi publik meskipun origin sukses. Origin multipel memerlukan verifikasi aktual terhadap URL terdampak setelah setiap tindakan yang relevan.
- Kebijakan `frame-ancestors` dapat memutus penyematan yang sah. Operator memilih kebijakan di preview, dan agent berhenti saat mendeteksi konflik atau tidak dapat menjaga header yang ada.
- SSH langsung bergantung pada jaringan operator dan konfigurasi klien. Server privat memerlukan VPN atau jalur SSH yang sudah disediakan administrator. KawalOps tidak mengetahui hasil login langsung ke host.
- Instalasi baru bergantung pada kesiapan signing key backend. Validasi staging harus menguji konfigurasi yang hilang dan rotasi agar kegagalan dapat didiagnosis sebelum perubahan host.

## Instalasi dan Update dengan Otorisasi Origin

- Dashboard hanya menerima pilihan ID aset Domain HTTPS terverifikasi di tenant yang sama. Backend mengonversinya ke hostname dan port, lalu menyertakannya pada perintah yang operator jalankan sendiri di host target.
- Agent yang diunduh dan sudah diverifikasi menyediakan subperintah lokal untuk menyiapkan origin. Gunakan parser topologi yang sama dengan heartbeat, validasi ulang rencana setelah konfirmasi TTY, simpankan perubahan secara atomik, dan pulihkan konfigurasi jika uji atau reload gagal. Slot konfigurasi berasal dari konfigurasi Nginx aktif dan hanya menerima virtual host khusus hostname tersebut.
- Jalur update menghasilkan URL rilis tanpa token enrollment baru, memeriksa identitas agent dan tenant di host, lalu mengganti biner bertanda tangan tanpa menulis ulang unit, mode, atau kredensial mTLS. Kegagalan setup Nginx dilaporkan terpisah dari hasil instalasi.
- Pemeriksaan topologi boleh membaca include standar Certbot pada path tetap `/etc/letsencrypt/options-ssl-nginx.conf` jika file dimiliki root, memenuhi izin file yang aman dan hanya memuat directive TLS standar. File ini tidak menjadi kandidat perubahan dan tidak dapat menarik include lain. Path eksternal lain tetap ditolak.

## Enrollment SSH dan Gerbang Execute

- Verifier SSH tertunda disimpan sebagai hash pada token enrollment. Saat token dikonsumsi, verifier dicocokkan dengan agent baru. Heartbeat mTLS pertama dengan metadata host menyelesaikan profil SSH dan menghapus verifier tertunda. Metadata berasal dari public host key OpenSSH aktif dan pilihan akun SSH lokal. Profil dan verifier legacy tetap dapat dipakai.
- Konfirmasi lokal opsional saat installer menyiapkan mode runtime dan hak khusus Nginx. Control Plane menyimpan gerbang Execute per agent yang tetap nonaktif sampai operator berizin menyetujuinya dengan MFA pada tenant yang memenuhi paket. Penolakan paket dan pencabutan gerbang berlaku sebelum penandatanganan dan dispatch.
