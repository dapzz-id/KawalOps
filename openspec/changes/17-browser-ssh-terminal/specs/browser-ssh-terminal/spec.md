# Spec Delta

## Purpose

Membuka sesi OpenSSH dari browser dashboard untuk operator dan endpoint server yang telah diotorisasi.

## ADDED Requirements

### Requirement: Terminal dari Dashboard Produksi

Dashboard MUST membuka dialog terminal saat operator memilih **Buka SSH**. Perangkat browser MUST terdaftar dengan MFA melalui SSH terkelola. Private key MUST dienkripsi di penyimpanan lokal browser dan hanya dibuka dengan passphrase di browser. Sesi lanjutan MUST dapat dimulai tanpa aplikasi eksternal atau impor berkas profil apabila perangkat masih terdaftar dan sesi dashboard sah.

#### Scenario: Operator memakai browser yang sudah terdaftar

- **WHEN** operator dengan sesi sah membuka SSH pada server terdaftar yang penerbitnya aktif
- **THEN** dashboard MUST meminta passphrase perangkat dan membuka terminal interaktif, termasuk masukan, keluaran, perubahan ukuran, dan penutupan sesi

#### Scenario: Browser belum memiliki key perangkat

- **WHEN** operator memakai browser baru atau penyimpanan lokal perangkat telah dihapus
- **THEN** dashboard MUST menawarkan pendaftaran perangkat dalam browser dengan MFA dan MUST menolak memulai sesi sampai perangkat terotorisasi

### Requirement: Transport dan Identitas Server Terverifikasi

Control Plane MUST mengikat tiket singkat sekali pakai pada sesi, tenant, aset, perangkat, dan endpoint yang disetujui. Backend MUST memetakan endpoint ke aset terdaftar pengguna. Relay MUST membatasi tujuan ke endpoint yang terikat pada tiket.

#### Scenario: Tujuan atau identitas tidak konsisten

- **WHEN** endpoint tidak lagi diizinkan, pin host berbeda, atau tiket salah tenant, perangkat, origin, atau sesi
- **THEN** sistem MUST menolak koneksi dan MUST menjelaskan cara memperbaiki pengikatan atau menyiapkan sesi baru

#### Scenario: Koneksi lewat jalur terotorisasi

- **WHEN** otorisasi browser dikonsumsi pertama kali dan sesuai dengan tujuan yang dipin
- **THEN** relay MUST meneruskan koneksi ke endpoint OpenSSH yang terikat pada aset tersebut dan menerapkan batas waktu, koneksi, buffer, dan egress

### Requirement: Autentikasi Operator di Browser

Browser MUST memverifikasi host key yang dipin sebelum autentikasi. Browser MUST memakai sertifikat pendek penerbit host untuk akun non-root. Passphrase, private key plaintext, dan isi terminal MUST tetap berada di browser dan host tujuan sesuai perannya. Kanal agent MUST tetap terbatas pada fungsi yang diizinkan saat ini.

#### Scenario: Endpoint diganti dengan host berkey berbeda

- **WHEN** host pada endpoint yang telah disetujui menyajikan key yang berbeda
- **THEN** browser MUST menghentikan handshake sebelum mengirim autentikasi SSH operator

### Requirement: Pencabutan Sesi SSH Browser

Control Plane MUST menutup transport yang dikelolanya dan menolak sesi baru ketika pengguna logout, perangkat dicabut, atau server memasuki retirement. Log MUST menyimpan hanya metadata peristiwa dan hasil yang diperlukan untuk audit. Dashboard MUST membedakan putusnya transport dari status proses pada host.

#### Scenario: Server diarsipkan saat terminal terbuka

- **WHEN** retirement mulai berlaku pada aset dengan sesi browser aktif
- **THEN** Control Plane MUST mencabut otorisasi transport, menutup koneksi browser aktif dalam batas waktu yang ditetapkan, dan melanjutkan lifecycle uninstall Change 14
