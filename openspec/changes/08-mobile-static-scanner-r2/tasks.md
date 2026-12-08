# Tasks

## 1. Skema Database & Operasi Objek R2 (`backend/database/` & `services/`)

- [x] 1.1 Buat migrasi PostgreSQL 16 tabel `mobile_static_scans` (terproteksi `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`, kolom `asset_id`, `platform` `android|ios`, `object_key`, `file_size_bytes`, `sha256_digest`, `status`, `package_identifier`, `version_name`, `summary_counts`, `purged_at`, timestamps)
- [x] 1.2 Perluas layanan Cloudflare R2 (`R2PresignService` & trait `R2ObjectClient` dengan implementasi S3 HTTP serta `MockR2ObjectClient`) untuk validasi upload prefix `tenant_id/mobile-scans/`, pengecekan `HEAD` ukuran/keberadaan objek, pengunduhan streaming berbatas ukuran, dan penghapusan `DELETE` objek otomatis

## 2. Static Analyzer APK/IPA & Guardrail Memori/DLP (`backend/src/app/services/` & `jobs/`)

- [x] 2.1 Implementasikan parser ZIP aman anti-zip-bomb & anti-zip-slip (`MobileArchiveGuard`: cek *magic bytes* `PK\x03\x04`, batas jumlah entri, batas ukuran dekompresi total/per-file, dan penghapusan otomatis direktori kerja sementara via RAII `Drop`)
- [x] 2.2 Implementasikan `MobileStaticAnalyzerService` untuk Android `.apk` (dekoder `AndroidManifest.xml` binary AXML: dangerous permissions, `debuggable`, `allowBackup`, `usesCleartextTraffic`, serta pemindaian string `.dex`/resource untuk URL HTTP cleartext & hardcoded secrets via `SecretRedactionService`) dan iOS `.ipa` (`Info.plist` `NSAppTransportSecurity`/`NSAllowsArbitraryLoads`, permissions `UsageDescription`, serta pola hardcoded secrets tersensor)
- [x] 2.3 Integrasikan job `mobile_static_scan` ke antrean serial `queue_name = 'scanner'` (`concurrency = 1`) di `scanner_worker.rs` dalam isolasi native `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`), hubungkan penyimpanan temuan terdeduplikasi ke `findings`, dan eksekusi auto-purge R2 (`purged_at` + `audit_logs`) di akhir tugas

## 3. Control Plane Endpoints & Penegakan Kuota (`backend/src/app/http/` & `routes/`)

- [x] 3.1 Implementasikan `MobileScanController`, request validator (`PresignMobileScanRequest`, `SubmitMobileScanRequest`), serta guard `SubscriptionQuotaGuard` (penolakan mutlak `Trial` dan enforcement kuota `max_mobile_scans_per_month` saat `presign-upload` & konsumsi atomik saat `submit`)
- [x] 3.2 Daftarkan rute `POST /api/v1/mobile-scans/presign-upload`, `POST /api/v1/mobile-scans/:id/submit`, `GET /api/v1/mobile-scans`, dan `GET /api/v1/mobile-scans/:id` di `routes/api.rs` dengan otorisasi RBAC (`asset.write` / `asset.read`) & RLS `kawalops_app`

## 4. Verifikasi Build, DLP/Anti-Zip-Bomb, & Dokumentasi

- [x] 4.1 Jalankan `cargo check --all-targets` dan `cargo test -- --include-ignored --test-threads=1` pada PostgreSQL 16 (`kawalops_app`) untuk menguji penguncian `Trial`, penegakan kuota `Lite`, validasi magic bytes + anti-zip-bomb dengan biner fixture `.apk`/`.ipa`, penyensoran secret DLP pada `findings`, serta pemanggilan auto-purge R2 via `MockR2ObjectClient`
- [x] 4.2 Verifikasi `openspec validate --all --strict --no-interactive` serta perbarui Bagian 3 dan Bagian 4 pada `docs/AI_HANDOFF.md`
