# Spec Delta

## Purpose

Memudahkan pengguna lanjut usia dan operator keamanan membaca status, berpindah halaman, dan menyelesaikan pekerjaan di Web SPA KawalOps pada berbagai ukuran layar.

## ADDED Requirements

### Requirement: Tata letak web responsif

Web SPA MUST menampilkan navigasi, formulir, dan tindakan utama pada lebar 320 CSS px ke atas tanpa gulir horizontal pada halaman. Data teknis yang memerlukan susunan dua dimensi MUST dapat digulir dalam areanya sendiri.

#### Scenario: Pemeriksaan temuan dan dialog pada ponsel

- **WHEN** pengguna membuka daftar temuan dan panel detail pada viewport 320 CSS px
- **THEN** pengguna dapat membaca label, mengakses kontrol, serta menutup panel tanpa gulir horizontal di luar tabel atau blok kode.

### Requirement: Keterbacaan status dan tindakan

Web SPA MUST menyediakan label tindakan yang jelas, teks isi utama sekurang-kurangnya 1 rem, kontras teks normal minimal 4,5:1, fokus keyboard yang terlihat, dan target sentuh minimal 44 × 44 CSS px untuk kontrol utama.

#### Scenario: Membaca dashboard pada kedua tema

- **WHEN** pengguna memantau dashboard dalam tema terang atau gelap
- **THEN** status server dan tingkat keparahan temuan dapat dibedakan lewat teks, dan fokus terlihat ketika berpindah kontrol dengan Tab.

#### Scenario: Membaca halaman pada zoom 200 persen

- **WHEN** pengguna memperbesar halaman hingga 200 persen pada viewport desktop
- **THEN** teks, navigasi, dan kontrol utama tetap dapat dibaca dan digunakan tanpa terpotong.

### Requirement: Kesinambungan alur operasional web

Web SPA MUST mempertahankan akses berbasis izin, data, dan hasil tindakan yang tersedia sebelum perubahan presentasi, termasuk konfirmasi dan status proses yang ditetapkan pada spesifikasi sebelumnya.

#### Scenario: Mengulangi tindakan pada tampilan baru

- **WHEN** pengguna menjalankan alur masuk dan MFA, triage, unggah, unduh, atau checkout yang telah tersedia
- **THEN** rute, izin, permintaan API, dan hasil tindakan tetap mengikuti perilaku sebelumnya.
