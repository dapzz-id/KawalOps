# Spec Delta

## Purpose

Memberi operator berizin akses ke klien SSH untuk aset Server yang terhubung dengan agent KawalOps.

## ADDED Requirements

### Requirement: Passphrase Akses Panel dan Otorisasi

Saat akses panel disiapkan untuk agent baru atau lama, dashboard MUST meminta passphrase baru. Backend MUST menyimpan hanya hash Argon2id dengan salt unik serta kebijakan hash akun, terikat pada tenant, operator dan Server lewat RLS. Backend MUST mengecek role, lingkup Server, revokasi, MFA segar dan passphrase sebelum membuka profil. Verifikasi MUST memakai rate limit dan audit metadata.

#### Scenario: Pendaftaran agent dengan akses panel SSH

- **WHEN** operator mengatur passphrase panel selama enrollment
- **THEN** sistem MUST mengecualikan passphrase dari perintah installer, URL, log, telemetri dan profil koneksi

### Requirement: Fingerprint SSH Otomatis pada Enrollment

Dashboard MUST meminta passphrase panel baru dan MFA saat enrollment dari web. Backend MUST mengikat verifier Argon2id ke token sekali pakai dan operator. Installer MUST mengambil fingerprint public host key OpenSSH yang aktif di host. Agent MUST melaporkan metadata SSH melalui heartbeat mTLS, dan backend MUST memakai laporan hanya dari agent yang menyelesaikan enrollment dengan token itu.

#### Scenario: Instalasi dengan OpenSSH aktif

- **WHEN** operator menyiapkan passphrase dan menjalankan perintah enrollment pada server dengan public host key yang didukung
- **THEN** panel MUST menerima fingerprint otomatis tanpa input manual. Private key SSH MUST tetap di host

#### Scenario: Pengguna menjalankan verifikasi dari tenant lain

- **WHEN** operator meminta profil SSH Server tenant lain atau tidak memiliki akses Server tersebut
- **THEN** backend MUST menolak sebelum verifikasi passphrase serta tidak mengungkap profil koneksi atau fingerprint

#### Scenario: Passphrase salah atau percobaan berulang

- **WHEN** operator gagal memverifikasi passphrase atau melampaui batas percobaan
- **THEN** backend MUST menolak akses profil dan mencatat kejadian tanpa menyimpan nilai passphrase

### Requirement: Koneksi SSH Langsung melalui Klien Pengguna

Panel MUST menyediakan aksi **Buka di klien SSH** untuk profil host, port, pengguna, dan fingerprint host key yang dikonfigurasi oleh admin berizin. Jika handler sistem tidak tersedia, panel MUST menampilkan detail koneksi yang dapat disalin setelah verifikasi. Klien pengguna MUST menggunakan koneksi SSH asli dan memvalidasi host key tepercaya. KawalOps MUST menjaga agent outbound-only dan MUST tidak menjalankan SSH, menyimpan private key SSH, merutekan terminal, atau mengubah firewall server.

#### Scenario: Operator lolos verifikasi

- **WHEN** operator lolos verifikasi KawalOps dan memilih tindakan **Buka di klien SSH**
- **THEN** klien perangkat pengguna MUST menangani koneksi dan autentikasi SSH menggunakan kredensialnya sendiri. Panel MUST menyatakan bahwa audit KawalOps mencatat pembukaan profil, sementara login SSH dicatat di host

#### Scenario: Host key berbeda

- **WHEN** server menyajikan host key yang berbeda dari fingerprint tepercaya
- **THEN** alur KawalOps MUST mengarahkan pengguna untuk menghentikan koneksi dan meminta admin memverifikasi perubahan key di luar sesi SSH
