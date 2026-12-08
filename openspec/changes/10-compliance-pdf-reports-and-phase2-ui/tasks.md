# Tasks

## 1. Backend Compliance PDF Generator & Cloudflare R2 Storage (`backend/`)

- [x] 1.1 Buat migrasi PostgreSQL 16 tabel `compliance_reports` (terproteksi `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`, kolom `framework` `technical_summary|executive_technical|uu_pdp|iso_27001|ojk_bi`, `status`, `object_key`, `file_size_bytes`, `disclaimer_version`, `expires_at`, `created_by_user_id`, timestamps) serta izin RBAC `report.generate` & `report.read`
- [x] 1.2 Implementasikan `ComplianceMapperService` (pemetaan temuan agent/eksternal/mobile ke kontrol **UU PDP**, **ISO 27001**, **OJK/BI** + disclaimer positioning vs manual PTaaS) dan `PdfReportGeneratorService` berbasis crate PDF pure-Rust ringan (tanpa Chromium)
- [x] 1.3 Implementasikan worker asinkron `report_worker.rs` (render PDF di memori berbatas -> upload ke R2 `tenant_id/reports/` via `R2ObjectClient`), endpoint `POST /api/v1/reports`, `GET /api/v1/reports`, dan `GET /api/v1/reports/:id/download` (Presigned URL TTL 5–15 menit + audit log `report.downloaded` + kunci fitur bagi `Trial` pada `SubscriptionQuotaGuard`)

## 2. Pembaruan Web Dashboard SPA Fase 2 (`frontend/`)

- [ ] 2.1 Implementasikan `DeterminateUploadBar` (`XMLHttpRequest` PUT langsung ke Cloudflare R2 dengan persentase 0–100% + tombol batal) dan `MultiStageQueueStepper` (`Menunggu Antrean` s.d. `Selesai` + info `Concurrency = 1`)
- [ ] 2.2 Implementasikan halaman/pane `ExternalScansPage` (wizard verifikasi DNS TXT/HTTP token *Pessimistic*, upload skema OpenAPI/Postman ke R2, trigger & daftar hasil scan eksternal + korelasi) dan `MobileScansPage` (upload `.apk`/`.ipa` ke R2 + temuan tersensor DLP + status `purged_at`)
- [ ] 2.3 Integrasikan tombol & modal `RemediationApprovalModal` (*Pessimistic Confirmation* + TOTP MFA + pemantau `before_state`/`after_state`/`rolled_back`) pada `FindingDetailDrawer` serta halaman `ComplianceReportsPage` (pemilihan framework sesuai paket, status progres, & tombol unduh Presigned URL R2)
- [ ] 2.4 Tambahkan uji komponen Vitest pada `frontend/src/test/` untuk `DeterminateUploadBar` (0–100% & batal), `MultiStageQueueStepper`, penguncian modal MFA Safe Remediation (*Pessimistic*), dan generasi/unduh laporan PDF

## 3. Pembaruan Flutter Android Companion App v2 (`mobile/`)

- [ ] 3.1 Tambahkan model & layar pemantauan progres *Multi-Stage Queue Stepper* untuk scan eksternal/mobile, status Safe Remediation dari API backend, dan pemrosesan push notifikasi FCM hasil scan & status remediasi
- [ ] 3.2 Implementasikan pemicu *on-demand external scan* pada aset berstatus `verified` melalui dialog *Pessimistic Confirmation* serta fitur daftar/unduh/buka Laporan PDF Kepatuhan melalui Presigned URL R2 secara aman (tanpa `url_launcher`/browser checkout)
- [ ] 3.3 Perbarui `mobile/test/companion_guardrails_test.dart` untuk memverifikasi alur scan status, pemicu scan terverifikasi *Pessimistic*, akses laporan PDF R2, serta audit ulang kepatuhan Google Play (nol modul scanner lokal & nol checkout BeliBayar)

## 4. Verifikasi Integrasi Akhir Fase 2 & Dokumentasi Handoff

- [ ] 4.1 Jalankan verifikasi `cargo check --all-targets` & `cargo test -- --include-ignored --test-threads=1` (`backend/` pada PostgreSQL 16 `kawalops_app`), `npm run test` & `npm run build` (`frontend/`), serta `flutter analyze`, `flutter test`, & `flutter build appbundle --release --obfuscate --split-debug-info=debug-info --target-platform=android-arm64` (`mobile/`, memastikan `.aab` < 25 MB)
- [ ] 4.2 Verifikasi `openspec validate --all --strict --no-interactive` serta perbarui Bagian 3 dan Bagian 4 pada `docs/AI_HANDOFF.md`
