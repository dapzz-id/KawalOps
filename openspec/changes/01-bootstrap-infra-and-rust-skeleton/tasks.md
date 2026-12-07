# Tasks

## 1. Infrastruktur Native Bare-Metal Linux VPS 4 GB (Nginx, systemd, & PostgreSQL 16 Lokal)

- [x] 1.1 Buat `infra/nginx/kawalops.conf` untuk menyajikan static build React Vite SPA (`frontend/dist`), penegakan TLS 1.3, dan reverse proxy rute `/api/`, `/agent/`, serta `/webhooks/` ke Backend Rust (`127.0.0.1:8080`)
- [x] 1.2 Buat `infra/systemd/kawalops-backend.service` untuk menjalankan release binary Backend Rust (`cargo build --release`) secara aman (user non-root, `Restart=always`, `MemoryMax=256M`, membaca `.env`) beserta catatan standar isolasi `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`, `concurrency = 1`) untuk Scanner Worker
- [x] 1.3 Buat konfigurasi tuning & skrip bootstrap PostgreSQL 16 native di `infra/postgres/` (`127.0.0.1:5432`, `shared_buffers = 512MB`, `row_security = on`, role non-superuser) serta skrip pemeriksaan pra-jalan host `infra/scripts/preflight-host-check.sh` (`Swap 4 GB`, `vm.swappiness=10`, `vm.vfs_cache_pressure=50`, alert RAM/Disk 80%)
- [x] 1.4 Buat templat `.env.example` terdokumentasi tanpa kredensial rahasia dengan `APP_HOST=127.0.0.1` dan `DATABASE_URL` mengarah ke PostgreSQL lokal (`127.0.0.1:5432`)

## 2. Kerangka Crate Backend Rust Bergaya Laravel (`SQLx`)

- [x] 2.1 Inisialisasi `backend/Cargo.toml` dengan dependensi inti terkunci (`axum`, `tokio`, `sqlx`, `serde`, `serde_json`, `tower`, `tower-http`, `tracing`, `tracing-subscriber`, SDK S3-compatible ringan `rusty-s3` untuk R2)
- [x] 2.2 Bangun struktur modul lengkap di `backend/src/`: `lib.rs`, `main.rs`, `bootstrap/` (`AppState`, DB pool, R2 client, router, job runner), `config/` (`app.rs`, `database.rs`, `storage_r2.rs`, `belibayar.rs`, `ai.rs`), dan `routes/` (`api.rs`, `agent_ingest.rs`, `webhooks.rs`)
- [x] 2.3 Bangun kerangka `backend/src/app/`: `http/controllers/health_controller.rs`, `http/middleware/tenant_rls.rs`, `http/requests/presign_request.rs`, `http/resources/api_response.rs` (`ApiResponse<T>` & error envelope standar), `models/`, `services/r2_presign_service.rs`, dan `jobs/`

## 3. Fondasi Migrasi PostgreSQL 16 (RLS, Partisi, & Antrean Kerja)

- [x] 3.1 Buat migrasi SQL awal untuk role aplikasi non-superuser (`NOBYPASSRLS`) dan fungsi helper konteks Row-Level Security (`app.current_tenant_id`)
- [x] 3.2 Buat migrasi tabel `jobs` transaksional beserta indeks pendukung pengambilan antrean `FOR UPDATE SKIP LOCKED` (termasuk pembatas `scanner` `concurrency = 1`) dan worker loop dasar di `backend/src/app/jobs/`
- [x] 3.3 Buat migrasi kerangka partitioned table `server_metrics` berbasis rentang waktu beserta job pemeliharaan partisi & pembersihan retensi 7–14 hari
- [x] 3.4 Buat kerangka direktori `backend/database/seeders/` untuk data referensi awal

## 4. Verifikasi & Dokumentasi Handoff

- [x] 4.1 Verifikasi ketiadaan artefak/referensi containerisasi pada `infra/` & kode, validasi OpenSpec (`openspec validate --all --strict`), serta kompilasi dan pengujian melalui `cargo check --all-targets` dan `cargo test`
- [x] 4.2 Perbarui Bagian 2, 3 (AI Changelog), dan 4 (Next Steps) pada `docs/AI_HANDOFF.md` untuk mencatat peralihan ke Native Bare-Metal Deployment
