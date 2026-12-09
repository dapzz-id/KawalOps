# Spec Delta

## Purpose

Mengenalkan fungsi KawalOps secara publik dan memudahkan pengguna menemukan akses akun serta informasi yang perlu ditindaklanjuti di dasbor.

## ADDED Requirements

### Requirement: Landing page publik dan akses akun yang jelas

Web SPA MUST menyediakan halaman publik di `/` yang menjelaskan pemantauan server, temuan keamanan, pemindaian aset terverifikasi, dan laporan kepatuhan, serta menyediakan jalur masuk dan pendaftaran organisasi.

#### Scenario: Pengunjung membuka halaman publik

- **WHEN** pengunjung membuka halaman awal tanpa sesi
- **THEN** halaman menampilkan pengantar dan fitur produk, pratinjau dengan data contoh berlabel, serta tombol **Masuk** dan **Daftar organisasi**.
- **AND** halaman tetap dapat dibaca dan dinavigasi pada lebar 320 CSS px dengan keyboard serta layar sentuh.

#### Scenario: Pengunjung mencoba contoh dasbor

- **WHEN** pengunjung memilih contoh server, temuan, atau laporan
- **THEN** pratinjau menampilkan skenario yang dipilih dan merespons interaksi pada data contoh, termasuk perubahan status temuan ilustratif.
- **AND** demo berjalan tanpa sesi, tidak mengakses API, dan tidak mengubah data organisasi.

#### Scenario: Pengguna membuka tautan operasional

- **WHEN** pengguna membuka tautan lama ke temuan atau detail server
- **THEN** pengguna yang berizin tetap dapat membuka rute itu dan pengguna tanpa sesi menjalani login sebelum kembali ke rute yang valid di aplikasi.

### Requirement: Dasbor dan akun memiliki hierarki visual yang berbeda

Web SPA MUST memprioritaskan kesehatan server, temuan terbuka, dan tindakan prioritas di dasbor. Halaman masuk MUST memusatkan perhatian pada langkah autentikasi saat ini.

#### Scenario: Ringkasan operasi dan rincian teknis

- **WHEN** operator membuka dasbor pada ponsel atau desktop
- **THEN** ringkasan kesehatan dan temuan muncul sebelum bagian detail, dan informasi CVE, keparahan, risiko, serta status tetap dapat ditinjau.
