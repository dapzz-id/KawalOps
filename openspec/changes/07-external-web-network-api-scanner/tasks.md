# Tasks

## 1. Skema Database & Antrean Prioritas Scanner (`backend/database/`)

- [x] 1.1 Buat migrasi PostgreSQL 16 (terproteksi `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`) untuk tabel `asset_verifications` (token DNS TXT/HTTP, timestamp verifikasi, metode), `external_scan_runs` (stage progress, metrics ringkas, summary, timestamps), dan `api_scan_schemas` (referensi `object_key` Cloudflare R2 `tenant_id/schemas/`, ukuran, tipe OpenAPI/Postman)
- [x] 1.2 Tambahkan dukungan prioritas antrean tier paket (`priority` pada payload/kolom antrean `jobs` dengan `idx_jobs_single_active_scanner` mempertahankan ketat `concurrency = 1`) dan batas total scan Trial pada `SubscriptionQuotaGuard`

## 2. Verifikasi Kepemilikan, Anti-SSRF & Mesin Pemindaian (`backend/src/app/services/` & `jobs/`)

- [x] 2.1 Implementasikan `SsrfGuardService` (validasi CIDR privat RFC1918/loopback/link-local/metadata cloud/IPv6 ULA, pin IP hasil resolusi pra-koneksi untuk mencegah DNS rebinding, dan pemeriksaan hop HTTP redirect) beserta unit test lengkap
- [x] 2.2 Implementasikan `OwnershipVerificationService` + endpoint `POST /api/v1/assets/:id/verify/challenge` dan `POST /api/v1/assets/:id/verify/confirm` (DNS TXT `_kawalops-verify`, HTTP `.well-known/kawalops-verify.txt` via `SsrfGuardService`, dan auto-verify bila `kawalops-agent` aktif pada host tenant yang sama)
- [x] 2.3 Implementasikan `ExternalScannerService` & `ApiDastService` (port probe non-destruktif terukur, SSL/TLS & sertifikat, HTTP security headers, DNS SPF/DKIM/DMARC, perayapan HTML/SPA ringan, dan pengujian OpenAPI/Postman dari R2 termasuk authenticated scanning ber-header aman + rate limiting per target)
- [x] 2.4 Implementasikan runner worker `scanner_worker.rs` dengan isolasi native Linux `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`, timeout keras per scan, reaper job macet, serta pelaporan stage progress)

## 3. Korelasi Eksternal-Internal & REST API (`backend/src/app/http/` & `routes/`)

- [x] 3.1 Implementasikan `CorrelationEngineService` yang mencocokkan temuan eksternal (`domain`/`api_endpoint`) terhadap `sbom_snapshots` & layanan aktif dari `kawalops-agent`, melakukan deduplikasi `findings`, menyesuaikan `contextual_risk_score`, dan memicu notifikasi insiden kritis
- [x] 3.2 Implementasikan `ExternalScanController`, DTO request (`ExternalScanRequest`), resource progres multi-stage, presign upload skema API ke R2, dan daftarkan rute `/api/v1/external-scans*` pada `routes/api.rs` dengan guard RBAC + RLS `kawalops_app`

## 4. Verifikasi Build, Keamanan Anti-SSRF, & Dokumentasi

- [x] 4.1 Jalankan `cargo check --all-targets` dan `cargo test -- --include-ignored --test-threads=1` pada PostgreSQL 16 (`kawalops_app`) yang menguji penolakan scan unverified, pemblokiran SSRF (`127.0.0.1`, `169.254.169.254`, DNS rebinding), serialisasi antrean `concurrency = 1`, pemuatan skema OpenAPI via R2 mock, dan peningkatan skor pada `CorrelationEngineService`
- [x] 4.2 Verifikasi `openspec validate --all --strict --no-interactive` serta perbarui Bagian 3 dan Bagian 4 pada `docs/AI_HANDOFF.md`
