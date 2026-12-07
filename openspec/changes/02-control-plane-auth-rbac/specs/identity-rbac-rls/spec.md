# Spec Delta

## Purpose

Menegakkan keamanan identitas pengguna melalui kewajiban Multi-Factor Authentication (MFA), otorisasi granular 5 peran RBAC, isolasi data multi-tenant mutlak berbasis PostgreSQL Row-Level Security (RLS), dan jejak audit yang tidak dapat diubah (*immutable audit trail*).

## ADDED Requirements

### Requirement: Autentikasi Pengguna dengan Kewajiban MFA
Sistem MUST mewajibkan pendaftaran dan verifikasi Multi-Factor Authentication (MFA berbasis TOTP beserta kode pemulihan terenkripsi) bagi pengguna Control Plane sebelum mengizinkan akses penuh ke endpoint operasional tenant.

#### Scenario: Login berhasil dengan tantangan MFA
- **WHEN** pengguna memasukkan kredensial email dan password yang valid pada akun yang telah memiliki faktor MFA aktif
- **THEN** sistem MUST mengeluarkan status tantangan MFA sementara dan baru menerbitkan token sesi akses penuh setelah pengguna memverifikasi kode OTP yang valid

#### Scenario: Penolakan akses operasional sebelum aktivasi MFA
- **WHEN** pengguna baru yang belum menyelesaikan aktivasi MFA mencoba mengakses endpoint manajemen aset atau temuan
- **THEN** middleware autentikasi SHALL menolak permintaan dengan status `403 Forbidden` dan mengarahkan pengguna untuk menyelesaikan pendaftaran MFA terlebih dahulu

### Requirement: Isolasi Multi-Tenant Ketat via Middleware PostgreSQL RLS
Setiap permintaan API yang berautentikasi tenant MUST dieksekusi di dalam konteks transaksi database yang menyetel `SET LOCAL app.current_tenant_id` sesuai identitas tenant terverifikasi, dan seluruh tabel bisnis multi-tenant MUST mengaktifkan `ENABLE ROW LEVEL SECURITY` serta `FORCE ROW LEVEL SECURITY`.

#### Scenario: Pencegahan akses silang antar-tenant (Cross-Tenant IDOR)
- **WHEN** pengguna dari `Tenant A` mencoba membaca, mengubah, atau menghapus ID aset atau temuan milik `Tenant B`
- **THEN** kebijakan PostgreSQL RLS MUST memastikan baris milik `Tenant B` tidak pernah terlihat atau termodifikasi, dan API mengembalikan `404 Not Found`

### Requirement: Kontrol Akses Berbasis Peran (5 Role RBAC)
Sistem SHALL menegakkan matriks otorisasi 5 peran standar pada setiap endpoint: `Owner`, `Admin`, `Security Analyst`, `DevOps`, dan `Read-Only Auditor`.

#### Scenario: Pembatasan peran Read-Only Auditor
- **WHEN** pengguna dengan peran `Read-Only Auditor` mencoba mengubah status tiket temuan, mendaftarkan aset baru, atau mengubah pengaturan kanal notifikasi
- **THEN** middleware `RbacGuard` MUST menolak permintaan dengan status `403 Forbidden` dan tetap mengizinkan pembacaan daftar aset, temuan, serta log audit

#### Scenario: Perubahan RBAC menggunakan konfirmasi otoritatif
- **WHEN** seorang `Owner` mengubah peran anggota tim atau mereset MFA anggota
- **THEN** Backend Rust MUST memproses perubahan secara otoritatif dalam satu transaksi database dan langsung membatalkan sesi aktif yang terdampak sebelum mengembalikan konfirmasi sukses (mendukung pola *Pessimistic Confirmation* di sisi klien)

### Requirement: Pencatatan Immutable Audit Trail
Sistem MUST mencatat seluruh peristiwa keamanan, perubahan peran RBAC/MFA, manajemen aset, perubahan status risiko kritis (`Accepted Risk`), dan konfigurasi integrasi ke dalam tabel `audit_logs` yang bersifat *append-only* (tidak dapat diubah atau dihapus oleh aplikasi).

#### Scenario: Larangan modifikasi dan penghapusan rekaman audit
- **WHEN** proses aplikasi atau query pengguna mencoba melakukan `UPDATE` atau `DELETE` pada baris di tabel `audit_logs`
- **THEN** hak akses role database dan trigger proteksi MUST menolak operasi tersebut dan mempertahankan integritas rekaman log asli
