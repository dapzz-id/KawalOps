# Proposal

## Why

Di Fase 1 MVP, KawalOps Control Plane baru mengandalkan telemetri internal dari `kawalops-agent` serta membatasi pemindaian eksternal aktif. Agar proposisi nilai *Continuous Threat Exposure Management (CTEM)* sesuai PRD Bagian 5.3, 5.4, 5.5, dan 9 terwujud secara aman pada VPS 4 GB RAM, Fase 2 harus menghadirkan modul verifikasi kepemilikan aset eksternal, scanner Web/Network/TLS/HTTP Security Headers & OpenAPI/Postman DAST non-destruktif yang terlindung dari abuse maupun SSRF, serta mesin korelasi visibilitas eksternal-internal untuk memangkas *false positive* di bawah 5%.

## What Changes

- Menambahkan alur verifikasi kepemilikan target nyata untuk aset eksternal (`domain` dan `api_endpoint`) melalui **DNS TXT Record** (`_kawalops-verify.<domain>`), **HTTP File Probe** (`/.well-known/kawalops-verify.txt`), atau validasi silang via `kawalops-agent` aktif, serta memblokir total pemindaian terhadap aset berstatus belum terverifikasi.
- Membangun tabel manajemen pemindaian & skema API (`external_scan_runs`, `api_scan_schemas`, terproteksi PostgreSQL RLS `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`) yang diantrekan lewat tabel `jobs` (`queue_name = 'scanner'`, indeks unik `idx_jobs_single_active_scanner` **`concurrency = 1`**) dan dijalankan di luar proses utama control plane dalam isolasi native Linux **`systemd-run`** (`MemoryMax=1G`, `CPUQuota=200%`, timeout keras per scan).
- Mengimplementasikan modul scanner Web/Network/TLS/HTTP Security Headers/DNS (SPF/DKIM/DMARC) dan DAST berbasis skema OpenAPI/Swagger atau Postman Collection (diunggah via Direct Presigned URL ke Cloudflare R2) dengan **Proteksi Anti-SSRF Mutlak** dan *adaptive rate limiting* non-destruktif.
- Mengimplementasikan `CorrelationEngineService` yang menyatukan temuan eksternal (port/banner/HTTP/API) dengan inventaris SBOM serta status layanan aktif dari `kawalops-agent` guna menyesuaikan `contextual_risk_score` dan memicu job notifikasi temuan kritis.
- Menegakkan kuota domain/API dan prioritas antrean sesuai paket pada `subscription_plans` (`Trial` maks. 2 scan prioritas terendah, `Lite` 1 domain, `Standar` 3, `Plus` 8, `Pro` 25 antrean prioritas, `Ultra` 60).

## Capabilities

### New Capabilities
- `external-attack-surface-scanner`: Verifikasi kepemilikan aset eksternal, antrean scanner `concurrency = 1` terisolasi `systemd-run`, modul Web/Network/TLS/OpenAPI DAST berproteksi Anti-SSRF, serta mesin korelasi eksternal-internal.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):**
  - `backend/database/migrations/`: tabel `asset_verifications`, `external_scan_runs`, dan `api_scan_schemas` (seluruhnya terisolasi RLS `kawalops_app`), serta penyesuaian prioritas/payload antrean `jobs` (`queue_name = 'scanner'`).
  - `backend/src/config/`, `backend/src/routes/api.rs`, `backend/src/app/{models,services,jobs,http/{controllers,requests}}/`: `OwnershipVerificationService`, `SsrfGuardService`, `ExternalScannerService`, `ApiDastService`, `CorrelationEngineService`, `scanner_worker.rs` (`systemd-run`), dan endpoint `/api/v1/assets/:id/verify*` & `/api/v1/external-scans*`.
  - `infra/systemd/`: helper konfigurasi batas `systemd-run` cgroups v2 tanpa Docker/Caddy.
- **Batas Cakupan (Zero Scope Creep):** Tidak mencakup Mobile Static Analysis `.apk`/`.ipa` (Change `08`), Safe 1-Click Agent Remediation (Change `09`), Compliance PDF & antarmuka Web/Mobile Fase 2 (Change `10`), maupun *arbitrary exploitation* yang bersifat destruktif terhadap infrastruktur klien.
