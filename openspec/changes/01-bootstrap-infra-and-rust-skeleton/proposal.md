# Proposal

## Why

Fase 1 MVP KawalOps membutuhkan fondasi infrastruktur produksi yang stabil di atas satu VPS 4 GB RAM tanpa risiko *Out-of-Memory* (OOM) maupun kehabisan disk 40 GB NVMe melalui arsitektur **Native Bare-Metal Linux** (Owner Override: tanpa overhead containerisasi, menggunakan runtime Nginx, systemd, dan PostgreSQL 16 yang telah terpasang langsung di OS), sekaligus menetapkan kerangka kode Backend Modular Monolith Rust berstruktur folder standar Laravel agar seluruh AI Coding Agent berikutnya membangun fitur di atas arsitektur, isolasi database multi-tenant, dan antrean kerja yang seragam.

## What Changes

- Menyediakan konfigurasi deployment **Native Bare-Metal Linux** pada Single-VPS (4 GB RAM, 4 vCPU, 40 GB NVMe + skrip validasi Swap 4 GB `vm.swappiness=10`, `vm.vfs_cache_pressure=50`, serta ambang alert RAM/Disk 80%) tanpa container runtime.
- Mengonfigurasi **systemd** (`infra/systemd/kawalops-backend.service`) untuk mengelola single release binary Backend Rust (`cargo build --release`) sebagai user non-root dengan `Restart=always`, pembacaan `.env`, dan batas keras memori `MemoryMax=256M`, serta menetapkan standar isolasi cgroups v2 (`systemd-run` dengan `MemoryMax=1G`, `CPUQuota=200%`, `concurrency = 1`) untuk Ephemeral Scanner Worker di Fase 2.
- Mengonfigurasi **PostgreSQL 16 Native (Lokal OS)** di `127.0.0.1:5432` dengan drop-in tuning memori (`shared_buffers = 512MB`), kerangka kebijakan Row-Level Security (RLS) berbasis `tenant_id` (`NOBYPASSRLS`), partisi tabel deret waktu (`server_metrics`) dengan retensi awal 7–14 hari, serta tabel antrean kerja transaksional berbasis `FOR UPDATE SKIP LOCKED`.
- Mengonfigurasi **Nginx Native** (`infra/nginx/kawalops.conf`, ~30–50 MB RAM, TLS 1.3) untuk menyajikan static build Web SPA (`frontend/dist`) dan meneruskan trafik `/api/`, `/agent/`, serta `/webhooks/` ke Backend Rust (`127.0.0.1:8080`).
- Menginisialisasi kerangka crate **Backend Modular Monolith Rust** (`Axum` + `Tokio` + `SQLx` + `Serde` + `Tower` + `Tracing`) di `backend/` yang mematuhi 100% pohon direktori standar Laravel (`bootstrap`, `config`, `routes`, `app/http/{controllers,middleware,requests,resources}`, `app/{models,services,jobs}`, `database/{migrations,seeders}`, `tests`).
- Menyediakan layanan fondasi **Cloudflare R2** (`R2Presign` service) untuk pembuatan S3-compatible Direct Presigned URL berjangka waktu singkat (5–15 menit) pada bucket privat terisolasi per prefix `tenant_id/`.

## Capabilities

### New Capabilities
- `bootstrap-infrastructure`: Deployment Native Bare-Metal Linux Single VPS 4 GB RAM (systemd `kawalops-backend.service`, Nginx TLS 1.3 + static serving `frontend/dist`, tuning PostgreSQL 16 lokal, batas keras cgroups `systemd-run` untuk scanner worker `concurrency = 1`, dan integrasi penyimpanan objek privat Cloudflare R2).
- `rust-laravel-foundation`: Kerangka Backend Modular Monolith Rust (`SQLx`) bergaya direktori Laravel, konfigurasi environment tervalidasi, format respons API seragam, fondasi migrasi PostgreSQL 16 (RLS & partisi `server_metrics`), dan runner antrean pekerjaan `FOR UPDATE SKIP LOCKED`.

### Modified Capabilities

## Impact

- **Direktori yang dibangun:** `infra/` (`nginx/kawalops.conf`, `systemd/kawalops-backend.service`, `postgres/`, `scripts/preflight-host-check.sh`), `.env.example`, dan `backend/` (kerangka crate Rust bergaya Laravel beserta migrasi dasar).
- **Keputusan arsitektur terkunci:** Driver database Rust dikunci pada **`SQLx`** dan deployment dikunci pada **Native Bare-Metal Linux** (tanpa containerisasi).
- **Di luar cakupan (Non-Scope Change 01):** Logika bisnis autentikasi MFA/RBAC (Change 02), biner `kawalops-agent` (Change 03), integrasi BeliBayar (Change 04), AI Copilot (Change 05), serta UI React/Flutter (Change 06).
