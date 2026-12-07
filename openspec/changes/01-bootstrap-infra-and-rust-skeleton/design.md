# Design

## Context

KawalOps menargetkan biaya infrastruktur tetap tahap Bootstrap yang sangat efisien di atas 1 VPS Ubuntu 24.04 LTS (4 GB RAM, 4 vCPU, 40 GB NVMe + 4 GB Swap). Berdasarkan **Owner Override**, seluruh runtime (Rust, Node/npm, Nginx, dan PostgreSQL 16) telah terpasang langsung di server, sehingga deployment dikunci menjadi **Native Bare-Metal Linux** (tanpa overhead daemon containerisasi). Arsitektur backend dikunci menjadi **Single Release Binary Modular Monolith dalam Rust (`Axum` + `Tokio` + `SQLx`)** yang ditata mengikuti **pohon direktori standar Laravel**.

## Goals / Non-Goals

**Goals:**
- Menjalankan layanan produksi secara native memakai `Nginx` + `systemd` (`kawalops-backend.service`, `MemoryMax=256M`) + `PostgreSQL 16` lokal (`127.0.0.1:5432`) untuk menjaga RAM idle ~1,1–1,4 GB dan puncak ~2,1–2,5 GB.
- Membangun kerangka crate Rust `backend/` sesuai struktur folder Laravel berbasis `SQLx` yang siap menerima modul domain di Change 02–06.
- Menyediakan fondasi PostgreSQL 16 lokal untuk tiga peran sekaligus: database relasional terisolasi RLS (`NOBYPASSRLS`), penyimpanan metrik terpartisi (`server_metrics`), dan antrean pekerjaan `FOR UPDATE SKIP LOCKED`.
- Menyediakan abstraksi client S3-compatible ringan untuk Direct Presigned URL Cloudflare R2.

**Non-Goals:**
- Tidak menggunakan containerisasi, orkestrasi Kubernetes, cluster database terpisah, ClickHouse, Redis, atau RabbitMQ.
- Tidak menulis implementasi fitur bisnis autentikasi/RBAC, agen server, billing BeliBayar, AI Copilot, maupun antarmuka Web/Mobile pada change ini.

## Decisions

1. **Deployment Native Bare-Metal Linux (Nginx + systemd + PostgreSQL 16 Lokal):**
   - *Keputusan:* Backend Rust dikompilasi dengan `cargo build --release`, diikat ke loopback `127.0.0.1:8080` di bawah unit `kawalops-backend.service` (user non-root `kawalops`, `MemoryMax=256M`, `ProtectSystem=strict`, `NoNewPrivileges=true`), dan diekspos melalui Nginx TLS 1.3 yang sekaligus melayani berkas statis `frontend/dist`. Untuk Fase 2, scanner worker diisolasi menggunakan unit transien `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`, `concurrency = 1`).
   - *Alasan:* Menghilangkan ~150–250 MB overhead daemon containerisasi pada VPS 4 GB, meminimalkan latensi jaringan lokal via loopback `127.0.0.1`, dan tetap menegakkan batas memori/CPU tingkat kernel melalui Linux cgroups v2.
2. **PostgreSQL 16 Lokal (`127.0.0.1:5432`) sebagai Unified Data, Time-Series & Queue Engine:**
   - *Keputusan:* Memakai satu instance PostgreSQL 16 native (`listen_addresses = '127.0.0.1'`, `shared_buffers = 512MB`, `work_mem = 4MB`, `max_connections = 60`, `row_security = on`) untuk relasional + RLS, partisi `server_metrics` harian, dan tabel `jobs` (`FOR UPDATE SKIP LOCKED`).
   - *Alasan:* Menghemat > 1,5 GB RAM dibandingkan menjalankan ClickHouse + RabbitMQ/Redis terpisah, serta mengisolasi port database dari internet publik.
3. **Isolasi Tenant via Session Variable PostgreSQL RLS (`SQLx`):**
   - *Keputusan:* Menyiapkan fungsi SQL `app_current_tenant_id()` (`current_setting('app.current_tenant_id', true)::uuid`) dengan `FORCE ROW LEVEL SECURITY` serta role aplikasi `kawalops_app` (`NOBYPASSRLS`), dipadukan dengan helper transaksi `SQLx` `SELECT set_config('app.current_tenant_id', $1, true)`.
   - *Alasan:* Konteks tenant otomatis bersih begitu transaksi selesai di connection pool `SQLx` dan mencegah kebocoran data lintas tenant (*deny-by-default*).
4. **Pemisahan Lapisan Rust Bergaya Laravel & Cloudflare R2 Direct Presigned URL:**
   - *Keputusan:* `routes/` memetakan path; `app/http/controllers/` menangani DTO (`requests/`) & serialisasi (`resources/`); logika domain di `app/services/` (termasuk `R2PresignService` AWS SigV4 TTL 5–15 menit di bawah prefix `tenant_id/`); akses data di `app/models/`; dan worker antrean di `app/jobs/`.
   - *Alasan:* Menjaga keterbacaan lintas AI Agent dan menjaga ruang disk 40 GB NVMe khusus untuk PostgreSQL.

## Risks / Trade-offs

- **[Risiko] Pengelolaan izin direktori dan pembaruan binary pada server bare-metal:**
  - *Mitigasi:* Unit `kawalops-backend.service` mengisolasi proses sebagai user sistem `kawalops` non-root dengan `ProtectSystem=strict` dan `PrivateTmp=true`, sehingga proses backend tidak dapat memodifikasi biner sistem atau konfigurasi `/etc`.
- **[Risiko] Akumulasi partisi `server_metrics` memenuhi disk 40 GB NVMe:**
  - *Mitigasi:* Menjalankan `MetricsPartitionJob` periodik untuk membuat partisi harian mendatang dan mengeksekusi `DROP TABLE` pada partisi yang melewati retensi 7–14 hari, ditambah pemeriksaan ambang RAM/Disk 80% pada `preflight-host-check.sh`.
