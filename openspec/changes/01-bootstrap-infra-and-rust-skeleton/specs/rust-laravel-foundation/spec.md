# Spec Delta

## Purpose

Menetapkan kerangka arsitektur Backend Modular Monolith Rust bergaya direktori Laravel beserta fondasi skema PostgreSQL 16 (Row-Level Security, partisi deret waktu, dan antrean kerja transaksional) sebagai standar baku bagi seluruh modul bisnis KawalOps.

## ADDED Requirements

### Requirement: Kepatuhan Struktur Direktori Backend Rust Bergaya Laravel
Crate Backend Rust di direktori `backend/` MUST mengimplementasikan struktur folder standar Laravel yang memisahkan `src/bootstrap/`, `src/config/`, `src/routes/`, `src/app/http/{controllers,middleware,requests,resources}`, `src/app/{models,services,jobs}`, `database/{migrations,seeders}`, dan `tests/` dalam satu biner Modular Monolith dengan target pemakaian RAM ~50–120 MB.

#### Scenario: Pemeriksaan struktur modul dan kompilasi kerangka Rust
- **WHEN** perintah `cargo check` dan `cargo test` dijalankan pada direktori `backend/`
- **THEN** proyek MUST berhasil dikompilasi tanpa error dengan seluruh modul (`config`, `bootstrap`, `routes`, `app::http`, `app::models`, `app::services`, `app::jobs`) terdaftar secara eksplisit sesuai pohon direktori baku

#### Scenario: Penyeragaman kontrak respons JSON dan endpoint healthcheck
- **WHEN** klien memanggil `GET /api/v1/health`
- **THEN** controller melalui serializer `app/http/resources` SHALL mengembalikan respons JSON terstruktur (`ApiResponse<T>`) yang memuat status layanan aplikasi dan konektivitas pool PostgreSQL

### Requirement: Fondasi PostgreSQL 16 RLS dan Partisi Metrik Waktu
Lapisan migrasi database di `backend/database/migrations/` MUST menyiapkan helper kebijakan Row-Level Security (RLS) berbasis variabel sesi `app.current_tenant_id` serta skema tabel partisi waktu untuk `server_metrics` guna mendukung pembersihan retensi metrik mentah 7–14 hari secara efisien tanpa fragmentasi disk.

#### Scenario: Isolasi sesi database berbasis variabel tenant
- **WHEN** transaksi database dijalankan pada tabel multi-tenant tanpa menyetel `app.current_tenant_id` yang cocok
- **THEN** kebijakan PostgreSQL RLS MUST menolak atau menyembunyikan seluruh baris milik tenant lain secara default (*deny-by-default*)

#### Scenario: Pengelolaan partisi tabel metrik deret waktu
- **WHEN** migrasi dasar dijalankan pada PostgreSQL 16
- **THEN** tabel `server_metrics` SHALL terbentuk sebagai partitioned table berdasarkan rentang waktu (`created_at` / `recorded_at`) sehingga partisi yang melewati batas retensi paket (7–14 hari pada fase awal) dapat dilepas atau dihapus tanpa operasi `DELETE` massal yang membebani I/O

### Requirement: Antrean Pekerjaan Transaksional PostgreSQL SKIP LOCKED
Modul `backend/src/app/jobs/` MUST menyediakan mekanisme antrean pekerjaan asinkron di atas PostgreSQL 16 menggunakan klausa `FOR UPDATE SKIP LOCKED` dengan dukungan status pekerjaan, percobaan ulang (*retry* dengan backoff), dan penegakan konkurensi worker.

#### Scenario: Pengambilan tugas antrean bebas kondisi balapan
- **WHEN** dua worker job mencoba mengambil tugas `pending` secara bersamaan dari tabel antrean PostgreSQL
- **THEN** query `SELECT ... FOR UPDATE SKIP LOCKED` MUST memastikan setiap tugas hanya diklaim oleh tepat satu worker tanpa memblokir worker lain dan menjaga tugas pemindaian tetap patuh pada kuota `concurrency = 1`
