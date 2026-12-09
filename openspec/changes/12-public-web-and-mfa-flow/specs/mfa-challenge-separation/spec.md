# Spec Delta

## Purpose

Memisahkan verifikasi MFA pada login dari izin pertama kali mendaftarkan atau mengganti faktor autentikasi pengguna.

## ADDED Requirements

### Requirement: Login reguler hanya memverifikasi faktor yang ada

Login reguler MUST menggunakan tantangan khusus verifikasi. UI MUST hanya menawarkan kode autentikator atau kode pemulihan pada tantangan tersebut. Server MUST menolak penggunaan tantangan verifikasi untuk meminta kunci aktivasi MFA.

#### Scenario: Login dengan faktor aktif

- **WHEN** pengguna dengan MFA aktif menyelesaikan tahap kata sandi
- **THEN** layar menampilkan input kode dan tidak menampilkan opsi QR atau kunci manual. Kode autentikator atau kode pemulihan yang valid dapat menyelesaikan login.

#### Scenario: Tantangan login tidak mengizinkan aktivasi faktor

- **WHEN** backend menerima permintaan menyiapkan MFA dengan tantangan verifikasi login, termasuk untuk akun tanpa faktor aktif
- **THEN** backend menolak permintaan tanpa mengirim atau mengubah kunci aktivasi.

### Requirement: QR MFA hanya pada pendaftaran atau penyiapan ulang yang sah

Web SPA MUST menampilkan QR dan kunci manual hanya pada alur aktivasi dengan tantangan yang dikeluarkan server untuk tujuan tersebut. Untuk faktor yang aktif atau sudah digunakan, server MUST mempertahankan penolakan pembuatan ulang yang tidak diotorisasi.

#### Scenario: Pengguna baru mengaktifkan autentikator

- **WHEN** pengguna membuka tahap aktivasi setelah registrasi yang sah
- **THEN** pengguna dapat memindai QR, memverifikasi kode, dan menyimpan kode pemulihan sebelum sesi operasional dibuka.

#### Scenario: Pengguna perlu menyiapkan ulang faktor

- **WHEN** faktor tidak tersedia karena penyiapan terputus atau reset MFA yang sah
- **THEN** setelah kata sandi diverifikasi, pengguna dapat meminta tautan sekali pakai ke email akun yang tersimpan. Hanya penukaran tautan yang belum digunakan dan belum kedaluwarsa yang mengizinkan penyiapan. Akses operasional tetap memerlukan verifikasi MFA.
