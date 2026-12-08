# Proposal

## Why

Seluruh mesin backend Fase 2 (Change `07` External/API Scanner, `08` Mobile Static Analysis R2, dan `09` Safe Allowlisted Remediation) memerlukan keluaran audit resmi siap regulator serta antarmuka operasional yang konsisten pada Web React SPA (`frontend/`) dan Flutter Android Companion v2 (`mobile/`). Change `10` menghadirkan generator **Laporan Kepatuhan PDF** (UU PDP, ISO 27001, OJK/BI) yang di-offload ke Cloudflare R2 sekaligus melengkapi UI Fase 2 di Web & Mobile sesuai standar **Skeleton Shimmer**, **Determinate R2 Upload Progress Bar**, **Multi-Stage Queue Stepper**, **Pessimistic Confirmation**, serta kepatuhan mutlak **Google Play Billing & Dual-Use Policy**.

## What Changes

- **Generator Laporan Kepatuhan PDF (`backend/`):**
  - Menambahkan tabel `compliance_reports` (terproteksi `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`) untuk metadata laporan, status generasi asinkron (`pending -> rendering -> uploaded -> failed`), kerangka regulasi (`technical_summary`, `executive_technical`, `uu_pdp`, `iso_27001`, `ojk_bi`), `object_key` Cloudflare R2 (`tenant_id/reports/`), dan `expires_at` retensi paket (`Lite` 30 hari, `Standar` 60 hari, `Plus` 90 hari, `Pro` 180 hari, `Ultra` 365 hari; **`Trial` terkunci**).
  - Mengimplementasikan engine generator PDF murni Rust yang hemat RAM (~20–40 MB sementara, tanpa Headless Chromium) untuk memetakan temuan CVE/CIS/External/Mobile ke kontrol **UU PDP**, **ISO 27001**, dan **OJK/BI** lengkap dengan disclaimer eksplisit bahwa *automated scanning* bukan pengganti audit manual PTaaS.
  - Mengunggah PDF langsung ke bucket privat Cloudflare R2 (tanpa menyimpan berkas di disk VPS 40 GB NVMe), menyediakan endpoint unduh Presigned URL TTL 5–15 menit, dan mencatat setiap pembuatan/unduhan laporan ke `audit_logs`.
- **Pembaruan Web Dashboard SPA (`frontend/`):**
  - Verifikasi kepemilikan aset DNS TXT / HTTP probe (*Pessimistic Confirmation*), **Determinate Upload Progress Bar (0–100%, batal)** direct-to-R2 untuk upload `.apk`/`.ipa` & skema OpenAPI/Postman, serta **Multi-Stage Queue Stepper** transparan untuk antrean serial `Concurrency = 1`.
  - Modul detail **External & Mobile Static Scans**, alur persetujuan **Safe 1-Click Agent Remediation** (*Pessimistic Confirmation* + TOTP MFA + pemantauan `before_state`/`after_state`/`rolled_back`), dan halaman **Compliance PDF Reports** lengkap dengan progres asinkron & tombol unduh R2.
- **Pembaruan Flutter Android Companion App v2 (`mobile/`):**
  - Memantau progres *Multi-Stage Queue Stepper* scan eksternal dan mobile static scan, memicu *on-demand external scan* hanya pada aset terverifikasi (*Pessimistic Confirmation*), memantau status Safe Remediation & push notifikasi FCM hasil scan/remediasi, serta mengakses/mengunduh Laporan PDF Kepatuhan dari Presigned URL R2 (`report.read`).
  - Mempertahankan audit mutlak kepatuhan **Google Play Store**: tetap **0 modul scanner lokal** di perangkat ponsel dan **0 alur/tautan checkout BeliBayar** maupun ajakan upgrade berbayar.

## Capabilities

### New Capabilities
- `compliance-pdf-reporting`: Pemetaan kontrol kepatuhan UU PDP / ISO 27001 / OJK-BI, rendering PDF murni Rust ke Cloudflare R2 ber-Presigned URL pendek, penguncian Trial, retensi, dan pencatatan audit.
- `phase2-web-and-mobile-ui`: Antarmuka Web React SPA dan Flutter Mobile Companion v2 untuk verifikasi & scan eksternal, upload R2 ber-progress bar 0–100%, Safe Remediation HITL+MFA, serta unduh laporan PDF secara aman dan patuh Google Play.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):**
  - `backend/`: migrasi `compliance_reports`, `ComplianceMapperService`, `PdfReportGeneratorService` + `report_worker.rs` (`queue_name = 'default'`), `ReportController`, rute `/api/v1/reports*`, serta penegakan fitur paket laporan pada `SubscriptionQuotaGuard`.
  - `frontend/`: halaman & komponen baru (`ExternalScansPage`, `MobileScansPage`, `ComplianceReportsPage`, modal `RemediationApprovalModal` + MFA, `DeterminateUploadBar`, `MultiStageQueueStepper`), serta pembaruan unit test Vitest (`ui_guardrails.test.tsx`).
  - `mobile/`: pembaruan model & layar (`ScansTab`/`ScanStatusDetail`, pemicu scan terverifikasi, tracker status remediasi, dan PDF report viewer/download via R2 Presigned URL) plus perluasan `companion_guardrails_test.dart`.
- **Batas Cakupan (Zero Scope Creep):** Tidak mengimplementasikan SSO/SAML, portal pemesanan PTaaS, Jira/GitHub Issues webhook integration, Dynamic Mobile Sandbox Emulator, atau distribusi Apple iOS App Store (seluruhnya masuk Fase 3).
