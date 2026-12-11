# Spec Delta

## Purpose

Menyiapkan terminal SSH browser dalam satu enrollment server dan memberi operator satu alur pengelolaan SSH yang tetap terikat pada aset terdaftar.

## ADDED Requirements

### Requirement: Perangkat browser terdaftar saat Add Server
Add Server MUST meminta satu passphrase SSH baru dan MFA sebelum menerbitkan perintah enrollment. Browser MUST menyimpan private key terenkripsi dan Control Plane MUST hanya menerima material publik dan bukti penguasaan key untuk alur ini.

#### Scenario: Login pada browser yang dipakai untuk pendaftaran
- **WHEN** operator menyelesaikan Add Server dan agent melaporkan SSH siap
- **THEN** operator MUST dapat memilih Buka SSH dari browser yang sama dan membuka key memakai passphrase semula tanpa impor file atau pendaftaran ulang

#### Scenario: Browser baru atau penyimpanannya hilang
- **WHEN** browser tidak lagi menyimpan key perangkat yang terdaftar
- **THEN** dashboard MUST menawarkan tindakan Tambah perangkat dengan MFA

### Requirement: Penerbit dan identitas host disiapkan oleh installer
Installer MUST menyiapkan SSH terkelola dengan persetujuan admin lokal dalam perintah enrollment yang sama. Profil baru yang kompatibel MUST memakai akun non-root kawalops dan port 22. Agent MUST melaporkan fingerprint terverifikasi melalui mTLS.

#### Scenario: Pemasangan baru yang kompatibel
- **WHEN** admin menjalankan perintah enrollment dan menyetujui pengaturan lokal
- **THEN** installer MUST memvalidasi konfigurasi OpenSSH, menyiapkan penerbit, dan melaporkan kesiapan

#### Scenario: Konfigurasi OpenSSH berbenturan
- **WHEN** akun, listener, atau aturan SSH lokal bertentangan dengan pengaturan installer
- **THEN** installer MUST mempertahankan akses admin, memulihkan perubahan parsial, dan melaporkan monitoring aktif serta alasan SSH belum siap bila enrollment agent berhasil

#### Scenario: Prompt akun yang dibuat installer
- **WHEN** operator membuka sesi interaktif baru pada akun `kawalops` yang dibuat installer di host kompatibel setelah enrollment atau update
- **THEN** shell MUST langsung menampilkan `user@hostname:direktori$` dan memperbarui bagian direktori setelah `cd`
- **AND** installer MUST mempertahankan konfigurasi akun operator dan membiarkan SSH yang sudah aktif berfungsi jika pengaturan prompt berbenturan

### Requirement: Sesi browser dibatasi pada host terdaftar
Transport MUST terikat pada tenant, agent mTLS, aset, operator, perangkat, sesi, dan tiket sekali pakai. Agent MUST memakai tujuan OpenSSH loopback yang diotorisasi admin lokal. Browser MUST memeriksa fingerprint dan memakai sertifikat pendek bagi akun non-root.

#### Scenario: Server belum punya relay per aset
- **WHEN** agent dan penerbit siap serta operator pada browser terdaftar meminta SSH
- **THEN** Control Plane MUST dapat membuka sesi tanpa konfigurasi relay manual per VPS atau meminta calon tujuan jaringan dari browser

#### Scenario: Pencabutan atau perubahan fingerprint
- **WHEN** aset diarsipkan, perangkat atau agent dicabut, sesi dashboard dicabut, atau host key berubah
- **THEN** sistem MUST menolak akses yang tidak lagi sah, memutus sesi terdampak dalam batas waktu, dan mempertahankan pemeriksaan identitas host

### Requirement: Satu panel SSH dan update yang idempoten
Dashboard MUST menampilkan SSH terkelola sebagai satu panel pada detail server. Update Agent MUST mempertahankan perangkat, key lokal, identitas mTLS, mode agent dan penerbit yang sudah valid.

#### Scenario: Operator memperbarui server yang sedang terhubung
- **WHEN** operator membuka Update Agent dan menjalankan perintahnya pada server terdaftar
- **THEN** dashboard MUST dapat membuat perintah tanpa meminta passphrase baru, checkbox penerbit, atau memilih origin Nginx

#### Scenario: Sesi sedang disiapkan
- **WHEN** browser sedang menunggu sertifikat atau melakukan handshake
- **THEN** dialog MUST menampilkan tahap yang sedang berlangsung dengan batas waktu serta pesan yang memungkinkan operator mencoba ulang

### Requirement: Persiapan origin dilakukan dari domain
Alur enrollment dan update MUST mengecualikan pemilihan origin remediasi Nginx. Persiapan Nginx MUST memakai domain eksplisit yang dipilih di konteks remediasi dan diotorisasi secara lokal.

#### Scenario: Tidak ada origin yang memenuhi syarat
- **WHEN** pemasangan agent berjalan pada server tanpa Nginx atau konfigurasi virtual host belum dapat dipetakan dengan aman
- **THEN** enrollment MUST dapat selesai dan dashboard MUST menjelaskan prasyarat remediasi dari panel domain

#### Scenario: Persiapan untuk dua domain terpisah
- **WHEN** server melayani dua domain dan operator memilih salah satu untuk remediasi
- **THEN** persiapan MUST hanya menyentuh virtual host yang dipilih, memeriksa konfigurasi sebelum reload, dan memulihkan perubahan jika verifikasi gagal
