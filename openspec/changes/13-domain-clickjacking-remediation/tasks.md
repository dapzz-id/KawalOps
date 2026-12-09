# Tasks

## 1. Pengikatan Domain dan Remediasi

- [x] 1.1 Tambahkan identitas rule clickjacking dan penyimpanan ikatan Domain–Agent–virtual host di `backend/database/migrations/` serta model dengan RLS dan relasi tenant. Pertahankan jalur pemindaian dan remediasi Server yang ada.
- [x] 1.2 Tambahkan pemeriksaan target pada controller remediasi dan heartbeat agent. Terapkan otorisasi, MFA, kuota, idempotensi, pencabutan ikatan, dan penandatanganan data target dalam satu alur persetujuan.
- [x] 1.3 Tambahkan parameter clickjacking bertipe pada katalog Rust dan playbook Nginx agent. Validasi virtual host, konfigurasi lokal, scope penulisan, preservasi header, snapshot, reload dan rollback.
- [x] 1.4 Hubungkan pilihan target dan kebijakan di `FindingDetailDrawer.tsx`, serta tampilkan status job origin dan verifikasi publik dari pemindai yang ada secara terpisah.

## 2. Provisioning Key Verifikasi

- [x] 2.1 Expose public key remediasi beserta fingerprint tepercaya dari backend dan integrasikan instalasi atomik oleh installer, termasuk validasi penolakan pin berbeda dan laporan kesiapan melalui mTLS.
- [x] 2.2 Tampilkan status key, paket, dan opt-in lokal. Dokumentasikan persiapan signing key backend, rotasi pin, pemasangan agent lama, aktivasi lokal dan izin systemd yang dibatasi.

## 3. Panel SSH

- [x] 3.1 Tambahkan profil SSH dan verifier Argon2id per operator dan Server dengan RLS, validasi profil, MFA, rate limit, batas paralel hashing, pencabutan akses panel, dan audit yang bebas kredensial.
- [x] 3.2 Tambahkan pengaturan passphrase baru pada alur pendaftaran yang menyertakan SSH dan pengaturan agent lama. Hubungkan panel SSH dengan konfirmasi backend, fingerprint host key, aksi membuka klien lokal, dan detail koneksi bila handler tidak tersedia.

## 4. Verifikasi

- [x] 4.1 Jalankan `cargo check --all-targets` dan `cargo test` pada backend serta agent. Verifikasi RLS lintas tenant, pemilihan target, job duplikat, pencabutan, putus pengikatan, paket, MFA, mode readonly, verifier dan rate limit.
- [ ] 4.2 Jalankan uji Linux staging terhadap Nginx dengan dua virtual host, CSP yang sudah aktif, kegagalan konfigurasi dan reload, rollback, respons publik dengan header berbeda, provisioning Lite, upgrade Standar, dan rotasi key.
- [ ] 4.3 Jalankan tes frontend dan `npm run build`. Uji panel dengan profil sah dan ditolak, klien SSH lokal dengan host key benar dan berubah, serta fallback tanpa handler SSH. Ukur konsumsi saat ada percobaan autentikasi paralel.
- [x] 4.4 Jalankan `openspec validate 13-domain-clickjacking-remediation --strict --no-interactive` dan catat hasil uji, status antrean, serta blocker aktual di `docs/AI_HANDOFF.md`.

## 5. Setup Origin dari Perintah Install dan Update

- [x] 5.1 Tambahkan pemilihan aset Domain terverifikasi dan perintah update tanpa enrollment ulang di dashboard dan backend Rust.
- [x] 5.2 Tambahkan update terverifikasi dan setup Nginx dengan konfirmasi terminal, validasi virtual host dan rollback. Pertahankan mode, konfigurasi layanan, dan identitas mTLS pada update.
- [ ] 5.3 Verifikasi perintah, penolakan target ambigu, konfigurasi yang sudah terpasang, verifikasi identitas update dan sintaks installer. Catat hasil dan langkah publikasi rilis di runbook dan handoff.

## 6. Enrollment SSH Terpadu dan Toggle Execute

- [x] 6.1 Tambahkan enrollment passphrase dan MFA, verifier Argon2id terikat token, serta pembentukan profil dari fingerprint host publik yang dilaporkan mTLS.
- [x] 6.2 Tambahkan persetujuan lokal pada installer dan gerbang Execute per server di backend serta dashboard. Cegah persetujuan dan dispatch pada paket tidak layak, mode lokal readonly, downgrade atau gerbang yang ditutup.
- [x] 6.3 Verifikasi endpoint, RLS, MFA, observasi fingerprint, kontrol paket dan job pending, build frontend serta pemeriksaan agent. Perbarui runbook dan catat uji Linux yang masih terbuka.
- [x] 6.4 Verifikasi agent dapat memeriksa include TLS standar Certbot tanpa menambah target tulis atau menerima include eksternal lain.
