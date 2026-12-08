# Proposal

## Why

Sesuai PRD Bagian 5.4 dan Bagian 9 (Fase 2), tim developer dan fintech membutuhkan *Mobile Application Security Testing (MAST — Static Analysis)* untuk mengaudit berkas `.apk` dan `.ipa` sebelum rilis ke Play Store / App Store tanpa menyentuh disk 40 GB NVMe VPS maupun menyematkan kode scanner berbahaya di aplikasi seluler pengguna. Dengan mengandalkan Direct Presigned URL ke **Cloudflare R2**, worker isolasi `systemd-run`, pipeline penyensoran `SecretRedactionService`, dan penghapusan otomatis biner pasca-scan, analisis statis berjalan hemat RAM dan aman secara privasi.

## What Changes

- Menambahkan skema & model `mobile_static_scans` (terisolasi `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`) yang merekam siklus `awaiting_upload -> queued -> downloading -> analyzing -> completed/failed`, metadata paket (`package_id`/`bundle_id`, `version_name`), serta status penghapusan biner di R2 (`purged_at`).
- Mengimplementasikan alur Direct-to-R2 Upload aman:
  1. `POST /api/v1/mobile-scans/presign-upload`: memeriksa kuota `max_mobile_scans_per_month` pada `SubscriptionQuotaGuard` (**mengunci ketat paket `Trial`** sebelum URL diterbitkan; menegakkan batas `Lite`: 1/bln, `Standar`: 3/bln, `Plus`: 10/bln, `Pro`: 30/bln, `Ultra`: 100/bln), memvalidasi ukuran file & `Content-Type` (`.apk` / `.ipa`), serta menerbitkan PUT Presigned URL TTL 5–15 menit di bawah prefix `tenant_id/mobile-scans/`.
  2. `POST /api/v1/mobile-scans/:id/submit`: memverifikasi keberadaan objek di R2 (`HEAD`), mengonsumsi kuota bulanan dalam transaksi atomik, dan memasukkan tugas analisis ke antrean `jobs` (`queue_name = 'scanner'`, **`concurrency = 1`**).
- Mengimplementasikan `MobileStaticAnalyzerService` yang dijalankan di dalam worker terisolasi **Native Bare-Metal Linux `systemd-run`** (`MemoryMax=1G`, `CPUQuota=200%`):
  - Memverifikasi *magic bytes* ZIP (`PK\x03\x04`), keberadaan struktur `AndroidManifest.xml` (untuk `.apk`) atau `Payload/*.app/Info.plist` (untuk `.ipa`), serta proteksi **anti-zip-bomb** (batas rasio kompresi, jumlah entri, dan ukuran dekompresi).
  - Mengaudit izin berbahaya Android/iOS, `android:debuggable`, `android:allowBackup`, `android:usesCleartextTraffic` / iOS App Transport Security (`NSAllowsArbitraryLoads`), algoritma enkripsi lemah/endpoint HTTP tidak terenkripsi, dan mendeteksi *hardcoded API keys/secrets* melalui `SecretRedactionService` DLP (nilai asli rahasia disamarkan sebelum disimpan ke `findings`).
- Mengimplementasikan penghapusan otomatis (*auto-purge*) berkas biner `.apk`/`.ipa` dari bucket privat R2 via S3 `DeleteObject` segera setelah analisis selesai maupun gagal permanen (didukung R2 Lifecycle Policy 24 jam sebagai pengaman ganda) serta catatan audit ke `audit_logs`.

## Capabilities

### New Capabilities
- `mobile-static-analysis-r2`: Upload direct-to-R2 terproteksi kuota paket berbayar, validasi magic bytes & anti-zip-bomb, analyzer statis `.apk`/`.ipa` di cgroup `systemd-run`, masking DLP rahasia, serta auto-purge objek R2 pasca-analisis.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):**
  - `backend/database/migrations/`: tabel `mobile_static_scans` + indeks & RLS `kawalops_app`.
  - `backend/src/app/services/r2_presign_service.rs`: penambahan helper signed `HEAD` & `DELETE` object R2 atau adapter S3 object manager (`R2ObjectClient`).
  - `backend/src/app/{models,services,jobs,http/{controllers,requests}}/`: `MobileStaticAnalyzerService`, integrasi dengan `scanner_worker.rs` (`systemd-run`), `MobileScanController`, serta rute `/api/v1/mobile-scans*` di `routes/api.rs`.
- **Batas Cakupan (Zero Scope Creep):** Tidak mengubah aplikasi Android Flutter untuk melakukan analisis di perangkat klien; tidak membangun Mobile Dynamic Analysis cloud emulator (Fase 3); tidak mengubah UI frontend/mobile (ditangani di Change `10`).
