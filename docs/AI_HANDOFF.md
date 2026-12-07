# KawalOps — Dokumen Handoff & Changelog Lintas AI Agent (`AI_HANDOFF.md`)

> Jembatan Memori Resmi, Protokol Transisi Antar-Sesi Coding Agent, dan Riwayat Sinkronisasi Repositori

## 1. Tujuan & Aturan Dokumen Handoff

Dokumen ini berfungsi sebagai jembatan memori persisten resmi lintas AI Coding Agent (seperti Antigravity Model Carbon/Neon, OpenAI Codex, Claude Code, maupun agen otonom lainnya). Tujuannya adalah memastikan kontinuitas konteks tanpa distorsi, mencegah regresi arsitektur, dan menjamin kepatuhan terhadap batasan operasional yang telah dikunci.

* **Aturan Wajib Baca:** Setiap AI Coding Agent yang baru diinisialisasi atau memulai sesi kerja **WAJIB** membaca file `AGENTS.md`, `openspec/project.md`, dan dokumen `docs/AI_HANDOFF.md` ini secara menyeluruh sebelum melakukan inspeksi mendalam, analisis berkas, atau memodifikasi baris kode apa pun di repositori.
* **Aturan Wajib Tulis:** Sebelum mengakhiri sesi kerja atau sebelum proses serah terima ke AI Agent berikutnya, agen yang sedang aktif **WAJIB** memperbarui **Bagian 3 (Log Perubahan Terbaru oleh AI)** dan **Bagian 4 (Daftar Tugas Berikutnya)** berdasarkan fakta aktual yang telah terverifikasi di workspace lokal (bukan berdasarkan rencana teoretis atau asumsi).
* **Aturan Anti-Inisiatif:** **DILARANG KERAS** memodifikasi `docs/PRD.md`, menambahkan cakupan fitur di luar spesifikasi OpenSpec yang telah disetujui, menginstal library/dependency baru di luar arsitektur resmi, atau mengganti tech stack terkunci tanpa persetujuan tertulis eksplisit dari pemilik proyek (*Project Owner*).

## 2. Ringkasan Konteks & Tech Stack Terkunci (Quick Reference Lintas AI)

Tabel berikut menyajikan ringkasan spesifikasi teknis terkunci yang wajib dijadikan acuan mutlak oleh semua agen saat mengeksekusi implementasi:

| Komponen Arsitektur | Spesifikasi & Batasan Teknis Terkunci |
| :--- | :--- |
| **Nama Produk & Domain** | **KawalOps** — Continuous Threat Exposure Management (CTEM) & Server Health/Security Monitoring Multi-Tenant. |
| **Infrastruktur Bootstrap (Owner Override — Native Bare-Metal Linux)** | Single VPS Ubuntu 24.04 LTS (4 GB RAM, 4 vCPU, 40 GB NVMe, 4 GB Swap `vm.swappiness=10`, `vm.vfs_cache_pressure=50`). **DILARANG menggunakan Docker / Docker Compose / Dockerfile / Caddy.** Seluruh runtime dijalankan native di OS: **Nginx** + **systemd** + **PostgreSQL 16 lokal (`127.0.0.1:5432`)**. Scanner Worker (Fase 2) diisolasi via **`systemd-run` cgroups** (`concurrency = 1`, `MemoryMax=1G`, `CPUQuota=200%`). Cloudflare R2 untuk penyimpanan artefak/laporan (Direct Presigned URL, bucket *strictly private*). |
| **Backend Modular Monolith** | **Rust** (`Axum` + `Tokio` + **`SQLx`**) dikompilasi sebagai single release binary (`cargo build --release`) dan dikelola **systemd** (`kawalops-backend.service`, non-root, `Restart=always`, `MemoryMax=256M`, bind `127.0.0.1:8080`) dengan **struktur folder standar Laravel** (`app/http/controllers`, `app/http/middleware`, `app/models`, `app/services`, `app/jobs`, `routes/`, `database/migrations/`, `config/`). Estimasi footprint memori \~50–120 MB. |
| **Server Security Agent** | Single static binary (`kawalops-agent`, Rust/Go, target RAM < 30 MB). Komunikasi *outbound-only* via HTTPS/gRPC mTLS. Mode default `--mode=readonly`. Mode remediasi `--mode=remediate-allowlisted` bersifat opt-in lokal dengan *allowlisted playbooks* terkompilasi dan *deny-list* mutlak untuk file sensitif sistem (`/etc/shadow`, `/etc/sudoers`, SSH private keys, environment files). |
| **Database & Antrean Pekerjaan** | **PostgreSQL 16 Native (Lokal OS `127.0.0.1:5432`, `shared_buffers = 512MB`)** dengan Row-Level Security (RLS, role aplikasi `NOBYPASSRLS`) terisolasi per tenant, partisi tabel pada metrik deret waktu (`server_metrics`), dan Job Queue berbasis transaksi internal menggunakan `FOR UPDATE SKIP LOCKED`. |
| **Frontend Web** | **Nginx Native** Reverse Proxy (TLS 1.3) + React Vite Static SPA (`frontend/dist`) + Tailwind CSS + TanStack Query (tanpa Caddy & tanpa Node.js SSR). Responsivitas Optimistic UI (< 50 ms) untuk triage risiko dan update label; Pessimistic Confirmation untuk tindakan kritis (revokasi mTLS, isolasi jaringan, trigger remediasi). Tampilan transisi menggunakan Skeleton Shimmer dan Top Progress Bar. |
| **Mobile Companion App** | Flutter Android-first (Riverpod, Dio, Skeletonizer). Notifikasi push darurat via Firebase Cloud Messaging (FCM). Penyimpanan kredensial sesi via Android Keystore. Kategori aplikasi B2B Companion App yang patuh penuh pada Google Play Billing dan Google Play Dual-Use/Security Policy. |
| **AI Security Copilot** | External LLM API (*Zero Data Retention* agreement) + Secret Redaction Pipeline (DLP lokal sebelum request dikirim) + PostgreSQL Semantic Cache untuk meminimalkan latency dan konsumsi token repetitif. |
| **Payment Gateway** | [BeliBayar](https://app.belibayar.id), Web Checkout Only. Biaya administrasi dinamis per kanal pembayaran (QRIS, VA, E-Wallet) ditanggung 100% oleh pembeli. Seluruh kalkulasi tarif dilakukan *server-side* pada Backend Rust, diverifikasi via webhook HMAC signature dan validasi idempoten. |

## 3. Log Perubahan Terbaru oleh AI (AI Changelog)

Tabel berikut mencatat riwayat perubahan repositori yang telah diselesaikan dan diverifikasi oleh masing-masing AI Agent:

| Tanggal & Versi | AI Agent / Sumber | Modul / Area | Ringkasan Perubahan | File Terdampak | Status Verifikasi |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 7 Des 2026 (v1.9) | Perencanaan Awal (Baseline) | Arsitektur Backend & Tata Kelola | Penetapan nama merek resmi **KawalOps**, penguncian PRD v1.9 (migrasi Backend Modular Monolith ke **Rust berstruktur direktori Laravel**), serta perumusan protokol operasional lintas agen (`AGENTS.md`, OpenSpec, dan `docs/AI_HANDOFF.md`). | `docs/PRD-KawalOps.md`, `docs/AI_HANDOFF.md` | Menunggu inisialisasi Fase 0 di lingkungan repositori lokal. |
| 7 Des 2026 (Fase 0) | Antigravity (Gemini 4 Carbon) | Tata Kelola AI & Inisialisasi OpenSpec | Penyusunan aturan lintas AI (`AGENTS.md` & `.antigravity/rules/00-core-constraints.md`), inisialisasi Git & `openspec init` (v2.3.0), pengisian `openspec/project.md` & `openspec/config.yaml`, serta pembuatan 6 proposal lengkap (`proposal.md`, `specs/`, `design.md`, `tasks.md`) untuk Fase 1 MVP (`01` s.d. `06`). | `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `.agents/skills/*`, `openspec/config.yaml`, `openspec/project.md`, `openspec/changes/01..06/*`, `docs/AI_HANDOFF.md` | Tervalidasi bersih (`openspec validate --all --strict`: 6 passed, 0 failed; PRD v1.9 utuh tidak berubah). Disetujui Project Owner. |
| 7 Des 2026 (Fase 1 - Change 01) | Antigravity (Gemini 4 Carbon) | Infra Bootstrap VPS 4 GB & Kerangka Backend Rust Laravel (`SQLx`) | Eksekusi awal `01-bootstrap-infra-and-rust-skeleton` (Task `1.1` s.d. `4.2`): kerangka Backend Rust bergaya Laravel berbasis **SQLx**, `R2PresignService` (AWS SigV4 5–15 menit & isolasi `tenant_id/`), serta 3 migrasi SQL dasar (RLS `NOBYPASSRLS`, antrean `jobs` `SKIP LOCKED`, partisi `server_metrics`). | `.gitignore`, `.env.example`, `infra/*`, `backend/*`, `openspec/project.md`, `openspec/changes/01-bootstrap-infra-and-rust-skeleton/tasks.md`, `docs/AI_HANDOFF.md` | Digantikan bagian infrastrukturnya oleh Owner Override Native Bare-Metal Linux pada sesi berikutnya di hari yang sama. |
| 7 Des 2026 (Owner Override — Native Linux) | Antigravity (Gemini 4 Carbon) | Migrasi Infra Bootstrap ke Native Bare-Metal Linux (Tanpa Docker & Tanpa Caddy) | Penyelarasan penuh `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `openspec/`, `infra/`, `.env.example`, dan `backend/` ke **Native Bare-Metal Linux** (`Nginx` + `systemd` `kawalops-backend.service` + `PostgreSQL 16` lokal `127.0.0.1:5432` + `systemd-run` cgroups `MemoryMax=1G` `CPUQuota=200%`); penghapusan total seluruh artefak Docker & Caddy. | Dihapus: `infra/docker-compose.yml`, `infra/backend.Dockerfile`, `infra/Caddyfile`, `infra/postgres/postgresql.conf`. Dibuat: `infra/nginx/kawalops.conf`, `infra/systemd/kawalops-backend.service`, `infra/postgres/{99-kawalops-tuning.conf,bootstrap-native-db.sql,README.md}`. Diubah: `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `.env.example`, `infra/scripts/preflight-host-check.sh`, `backend/src/config/app.rs`, `backend/tests/foundation_integration_test.rs`, `openspec/{config.yaml,project.md}`, `openspec/changes/{01,06}/*`, `docs/AI_HANDOFF.md`. | Terverifikasi bersih: audit referensi Docker/Caddy = 0 match, `cargo check --all-targets` OK, `cargo test` OK (`6 passed, 0 failed`), `openspec validate --all --strict` OK (`13/13 tasks`). |
| 8 Des 2026 00:34 WIB | OpenAI Codex (GPT-6) | `02-control-plane-auth-rbac` | Identitas global, MFA dan JWT, RBAC, RLS, audit log, aset, temuan, KPI, serta antrean Email dan Slack. | `backend/`, `.env.example`, checklist Change 02, dan `docs/AI_HANDOFF.md` | `cargo check --all-targets` lulus. Semua 10 tes lulus dengan PostgreSQL 16.16. |
| 8 Des 2026 00:55 WIB | OpenAI Codex (GPT-6) | `03-kawalops-agent-readonly` | Meninjau spesifikasi agent, jalur Nginx, dan hook pencabutan kredensial saat hapus aset. Implementasi menunggu keputusan #6 dan #8. | `docs/AI_HANDOFF.md` | Pemeriksaan backend dan 10 tes yang sudah ada lulus pada PostgreSQL 16.16. Validasi OpenSpec lulus untuk 6 change. Implementasi Change 03 masih 0/11. |
| 8 Des 2026 01:01 WIB | OpenAI Codex (GPT-6) | `03-kawalops-agent-readonly` | Mencatat keputusan Owner, menambah skema agent, menghubungkan pencabutan kredensial aset, dan menyiapkan pembaca berkas Linux. | `agent/`, migrasi dan uji backend, OpenSpec Change 03, `docs/AI_HANDOFF.md` | 1/11 task. 11 tes backend pada PostgreSQL 16.16, 1 uji deny-list pada host, dan 6 change OpenSpec lulus. |
| 8 Des 2026 01:07 WIB | OpenAI Codex (GPT-6) | `03-kawalops-agent-readonly` | Mencatat lifecycle mTLS dan ambang Offline, menerapkan monitor heartbeat, serta menambah operasi token dan validasi sidik jari sertifikat. | Backend, OpenSpec Change 03, `docs/AI_HANDOFF.md` | 2/11 task. 11 tes PostgreSQL 16.16, 1 uji deny-list pada host, dan 6 change OpenSpec lulus. |
| 8 Des 2026 01:22 WIB | OpenAI Codex (GPT-6) | `03-kawalops-agent-readonly`, Batch A | Enrollment, rotasi dan revokasi mTLS, ingestion heartbeat/SBOM/CIS terkompresi, serta penyimpanan atomik kredensial agent. | `agent/`, backend mTLS dan ingestion, konfigurasi Nginx, checklist, handoff | 4/11 task. 12 tes backend pada PostgreSQL 16.16 dan validasi ketat OpenSpec lulus. |

### [2026-12-08 01:22 WIB] — OpenAI Codex (GPT-6)

- **OpenSpec Change ID** `03-kawalops-agent-readonly`, Batch A. Task `1.2` dan `3.1` terverifikasi.
- **Perubahan** Token enrollment 15 menit dikonsumsi dalam transaksi tenant yang menerbitkan sertifikat klien 30 hari. Advisory lock per tenant menjaga kuota tanpa memberi role runtime izin mengubah paket. Agent memakai TLS 1.3 outbound dan membuat CSR serta kunci secara lokal. Rotasi mulai saat sisa masa berlaku paling lama tujuh hari. Agent menyimpan pasangan kredensial dengan izin `0600` melalui rename dan fsync, serta memakai ulang CSR ketika permintaan rotasi diulang. Backend mengakhiri akses sertifikat lama saat sertifikat baru dikonfirmasi atau saat masa tenggang lima menit habis. Revokasi eksplisit juga menyetel status aset menjadi `revoked`. Ingestion memvalidasi sidik jari sertifikat yang diverifikasi oleh proxy, menerima gzip dan zstd, dan menyimpan heartbeat, diff SBOM, serta laporan CIS dalam transaksi RLS.
- **File dibuat** `agent/src/{main,transport}.rs`, `backend/src/app/http/controllers/agent_controller.rs`, dan `backend/database/migrations/20261208000009_agent_rotation_recovery.sql`.
- **File diubah** `.env.example`, `agent/{Cargo.toml,Cargo.lock}`, `backend/{Cargo.toml,Cargo.lock}`, `backend/src/app/http/controllers/mod.rs`, `backend/src/app/services/{agent_mtls_service,asset_credential_revoker}.rs`, `backend/src/bootstrap/app_state.rs`, `backend/src/main.rs`, `backend/src/routes/{agent_ingest,api}.rs`, `backend/tests/foundation_integration_test.rs`, `infra/nginx/kawalops.conf`, checklist Change 03, dan `docs/AI_HANDOFF.md`.
- **Hasil uji dan build** `cargo check --all-targets` dan `cargo test` lulus di backend dan agent. Pemeriksaan silang agent musl Linux x86_64 dan aarch64 lulus. Seluruh migrasi dan 12 tes backend lulus pada database baru PostgreSQL 16.16 sebagai `kawalops_app`. Uji integrasi menggunakan koneksi TLS 1.3 sungguhan dengan proxy Rust untuk menguji token sekali pakai, heartbeat gzip, diff SBOM zstd, laporan CIS, retry rotasi, serta HTTP `401` setelah penggantian dan revokasi sertifikat. `nginx -t` lulus pada Nginx Windows 1.30.8 dengan sertifikat fixture. OpenSpec strict meluluskan keenam change.
- **Verifikasi tertunda** Uji agent di runtime Linux mencakup pergantian file atomik, symlink deny-list, dan RSS di bawah 30 MB. Ketiganya belum dieksekusi di host Windows. Uji endpoint memakai proxy TLS Rust, sedangkan uji Nginx memvalidasi sintaks. Uji staging Native Linux memerlukan CA agent dan proxy secret deployment sesuai `.env.example` dan konfigurasi Nginx.

### [2026-12-08 01:07 WIB] — OpenAI Codex (GPT-6)

- **OpenSpec Change ID** `03-kawalops-agent-readonly`.
- **Perubahan** Job heartbeat berjalan periodik per tenant melalui transaksi RLS, mengubah status server setelah tiga interval terlewat dan menggunakan trigger notifikasi Change 02. Operasi database menerbitkan token 15 menit, mengonsumsi token sekali pakai, serta memeriksa sidik jari sertifikat dan batas tenggang supersesi. Keputusan masa berlaku 30 hari, rotasi mulai pada sisa tujuh hari, dan penyimpanan atomik kunci serta sertifikat dicatat di OpenSpec.
- **File dibuat** `backend/database/migrations/20261208000008_agent_heartbeat_interval.sql`, `backend/src/app/jobs/agent_heartbeat_job.rs`, dan `backend/src/app/services/agent_mtls_service.rs`.
- **File diubah** `backend/src/app/{jobs,services}/mod.rs`, `backend/src/bootstrap/app_state.rs`, `backend/tests/control_plane_database_test.rs`, `openspec/changes/03-kawalops-agent-readonly/{design.md,tasks.md,specs/server-agent-telemetry/spec.md}`, dan `docs/AI_HANDOFF.md`.
- **Hasil uji dan build** `cargo check --all-targets` serta `cargo test` lulus untuk backend dan crate agent. Pemeriksaan silang agent untuk Linux musl x86_64 dan aarch64 lulus. `cargo test -- --include-ignored` meluluskan 11 tes pada PostgreSQL 16.16 sebagai `kawalops_app`, mencakup token sekali pakai, penolakan sidik jari setelah revokasi, dan batas heartbeat 89/90 detik serta satu job alert. OpenSpec strict meluluskan keenam change.
- **Verifikasi tertunda** Host Windows menjalankan uji pola deny-list. Uji symlink dan pengukuran RSS membutuhkan runtime Linux. Penolakan pada koneksi mTLS masih membutuhkan jalur Nginx/ingestion dan sertifikat klien sungguhan. Penandatanganan sertifikat, kuota enrollment, rotasi agent, kolektor, audit CIS, installer R2, dan pencocokan CVE masih dalam antrean Change 03.

### [2026-12-08 01:01 WIB] — OpenAI Codex (GPT-6)

- **OpenSpec Change ID** `03-kawalops-agent-readonly`.
- **Ringkasan perubahan** Keputusan Owner mengunci Rust untuk Linux x86_64/aarch64 dan menjadwalkan Windows Server untuk Fase 2/3. Implementasi platform akan dipisah melalui trait. Transport dikunci ke HTTPS REST terkompresi (gzip/zstd) via Nginx, dengan token sekali pakai saat enrollment melalui TLS 1.3 dan mTLS wajib untuk rotasi serta ingestion. Menambah skema agent berlingkup tenant, pencabutan token dan sertifikat pada hook penghapusan aset, dan pembaca berkas dengan daftar izin dan blokir permanen.
- **File dibuat** `backend/database/migrations/20261208000007_create_agent_ingestion.sql`, `agent/Cargo.toml`, `agent/Cargo.lock`, `agent/src/lib.rs`, dan `agent/src/safe_fs_reader.rs`.
- **File diubah** `backend/src/app/services/asset_credential_revoker.rs`, `backend/tests/control_plane_database_test.rs`, `openspec/changes/03-kawalops-agent-readonly/{design.md,tasks.md,specs/server-agent-telemetry/spec.md}`, dan `docs/AI_HANDOFF.md`.
- **Hasil uji dan build** `cargo check --all-targets` lulus di backend dan crate agent. Pemeriksaan agent juga lulus untuk target musl x86_64 dan aarch64. `cargo test` backend meluluskan 6 tes standar. `cargo test -- --include-ignored` meluluskan 11 tes pada PostgreSQL 16.16 sebagai `kawalops_app`, termasuk isolasi dan pencabutan kredensial dalam transaksi penghapusan aset. Satu uji unit deny-list lulus pada host Windows. Validasi strict OpenSpec meluluskan enam change.
- **Blocker dan batas verifikasi** Keputusan masa berlaku token/sertifikat, jendela rotasi, dan ambang Offline masih terbuka. Uji symlink membutuhkan runtime Linux. Uji penolakan sertifikat pada endpoint mTLS dan pengukuran RSS menunggu implementasi.

### [2026-12-08 00:55 WIB] — OpenAI Codex (GPT-6)

- **OpenSpec Change ID** `03-kawalops-agent-readonly`.
- **Ringkasan perubahan** Membaca proposal, desain, dua spesifikasi kapabilitas, dan checklist. Memeriksa route ingestion yang masih kosong, konfigurasi reverse proxy Nginx, dan transaksi `AssetCredentialRevoker` dari Change 02. Sesi ini memperbarui catatan handoff.
- **File diubah** `docs/AI_HANDOFF.md`.
- **Hasil uji dan build** `cargo check --all-targets` lulus di `backend/`. `cargo test` meluluskan 6 tes dan melewati 4 tes yang membutuhkan database. `cargo test -- --include-ignored` meluluskan seluruh 10 tes backend pada PostgreSQL 16.16 dengan role `kawalops_app` dan sembilan migrasi yang sudah ada. `openspec validate --all --strict --no-interactive` meluluskan 6 change.
- **Blocker dan batas verifikasi** Keputusan target OS MVP serta protokol transport dan alur enrollment masih menunggu pemilik proyek (#6 dan #8). Uji deny-list, revokasi sertifikat mTLS, dan konsumsi RAM agent menunggu implementasi Change 03.

### [2026-12-08 00:34 WIB] — OpenAI Codex (GPT-6)

- **OpenSpec Change ID:** `02-control-plane-auth-rbac`.
- **Ringkasan perubahan**
  - Menambahkan identitas email global dengan keanggotaan tenant, MFA TOTP, 10 kode pemulihan sekali pakai, Argon2id, AES-256-GCM, JWT HS256, pergantian tenant, serta pencabutan sesi. Sesi tantangan berlaku 5 menit dan sesi akses berlaku 60 menit. Reset MFA global membatalkan sesi lintas tenant melalui versi sesi. Perubahan role dan transfer ownership mencabut sesi terdampak dalam transaksi yang sama dengan perubahan dan audit.
  - Menetapkan lima role sesuai matriks Owner. Pool runtime memvalidasi `kawalops_app` dengan `NOSUPERUSER` dan `NOBYPASSRLS`. Query domain bertenant memakai `begin_tenant_rls_transaction`, dan tabel domain baru memakai `ENABLE` serta `FORCE ROW LEVEL SECURITY`. Audit log memakai privilege append-only dan trigger penolak mutasi.
  - Menerapkan trial 14 hari per slug organisasi unik, batas satu Owner dan kuota aset trial, serta status baca-saja setelah kedaluwarsa. Tersedia CRUD/filter aset, reset verifikasi ketika identifier berubah, pencabutan kredensial dan pembatalan job pending saat penghapusan, snapshot audit sebelum cascade temuan, triage idempoten dengan alasan, pembukaan kembali Accepted Risk kedaluwarsa, dan KPI tertimbang untuk server `active`/`offline` serta aset eksternal `verified`.
  - Menambahkan pengelolaan kanal Email dan Slack. Temuan Critical baru pada aset Production dan transisi server dari `active` ke `offline` memicu job per kanal dalam transaksi. Worker memproses job dengan `SKIP LOCKED`, throttling, retry terbatas, dan pemulihan lease. Change 03 dapat menggunakan status server dan hook pencabutan kredensial ini saat menghubungkan enrollment, heartbeat, serta mTLS.
- **File dibuat**
  - `backend/database/migrations/20261208000001_create_control_plane_tenants.sql`, `20261208000002_create_assets_findings_and_notification_channels.sql`, `20261208000003_create_immutable_audit_logs.sql`, `20261208000004_create_control_plane_identity.sql`, `20261208000005_protect_asset_credentials_and_tenant_jobs.sql`, dan `20261208000006_queue_critical_finding_alerts.sql` dalam direktori migrasi yang sama. Seeder di `backend/database/seeders/control_plane_rbac.json`.
  - `backend/src/app/http/controllers/{asset_controller,auth_controller,finding_controller,notification_controller,team_controller}.rs`, `backend/src/app/http/middleware/{auth_jwt,rate_limiter,rbac_guard}.rs`, `backend/src/app/http/requests/control_plane_auth.rs`, dan `backend/src/app/http/resources/control_plane.rs`.
  - `backend/src/app/jobs/notification_worker.rs`, `backend/src/app/models/finding.rs`, `backend/src/app/services/{asset_credential_revoker,auth_service,finding_risk,mfa_service,notification_service}.rs`, dan `backend/tests/control_plane_database_test.rs`.
- **File diubah**
  - `.env.example`, `backend/{Cargo.toml,Cargo.lock}`, `backend/src/app/http/{controllers,middleware,requests,resources}/mod.rs`, `backend/src/app/http/middleware/tenant_rls.rs`, `backend/src/app/jobs/{mod,worker}.rs`, `backend/src/app/{models,services}/mod.rs`, `backend/src/bootstrap/{app_state,database}.rs`, `backend/src/config/app.rs`, `backend/src/main.rs`, `backend/src/routes/api.rs`, dan `backend/tests/foundation_integration_test.rs`.
  - `openspec/changes/02-control-plane-auth-rbac/tasks.md` dan `docs/AI_HANDOFF.md`.
- **Hasil uji dan build**
  - `cargo check --all-targets` lulus pada Rust 1.100.1. `cargo test` menjalankan 6 tes standar dan melewati 4 tes yang memerlukan database.
  - `cargo test -- --include-ignored` dengan `KAWALOPS_TEST_DATABASE_URL` dan `kawalops_app` pada PostgreSQL 16.16 menjalankan seluruh 10 tes dengan 0 kegagalan. Suite menguji MFA, 5 role, pergantian tenant, invalidasi lintas tenant setelah reset MFA, `404` lintas tenant, KPI, cascade, privilege audit, dan retry Email/Slack lewat transport uji.
  - Startup backend lewat SQLx menerapkan 9 migrasi pada database baru. `/api/v1/health` mengembalikan `database=connected`. `openspec validate --all --strict --no-interactive` lulus untuk 6 perubahan.
- **Blocker dan batas verifikasi**
  - Pengiriman ke penyedia Email dan Slack staging menunggu kredensial lingkungan. Runtime memerlukan `CONTROL_PLANE_JWT_KEY` dan `CONTROL_PLANE_ENCRYPTION_KEY` yang berbeda serta pengaturan penyedia Email yang dipilih.
  - Probe DNS TXT/HTTP untuk verifikasi target eksternal mengikuti batas fase pada proposal 02. Change 02 menyimpan status dan menangani reset serta pencabutan token. Kuota scan eksternal, penegakan kuota AI, dan retensi metrik khusus trial perlu dipakai ketika jalur eksekusi modul terkait tersedia.

### [2026-12-07 23:57 WIB] — Antigravity (Gemini 4 Carbon)
- **OpenSpec Change ID:** `01-bootstrap-infra-and-rust-skeleton` (Owner Override — Native Bare-Metal Linux Alignment)
- **Ringkasan Perubahan:**
  - Mencatat keputusan **Owner Override (Tanpa Docker & Tanpa Caddy)** ke dalam `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `openspec/project.md`, `openspec/config.yaml`, `openspec/changes/01-bootstrap-infra-and-rust-skeleton/*`, dan `openspec/changes/06-web-and-flutter-companion-v1/*` tanpa menyentuh `docs/PRD-KawalOps.md`.
  - Menghapus seluruh berkas containerisasi dan Caddy (`infra/docker-compose.yml`, `infra/backend.Dockerfile`, `infra/Caddyfile`, dan `infra/postgres/postgresql.conf`).
  - Membangun konfigurasi Native Bare-Metal Linux: `infra/nginx/kawalops.conf` (TLS 1.3, penyajian static build `frontend/dist`, reverse proxy `/api/`, `/webhooks/`, dan `/agent/` ke `127.0.0.1:8080`), `infra/systemd/kawalops-backend.service` (user non-root `kawalops`, `Restart=always`, `MemoryMax=256M`, membaca `.env`, beserta standar `systemd-run` cgroups `MemoryMax=1G` & `CPUQuota=200%` untuk Scanner Worker), serta `infra/postgres/` (`99-kawalops-tuning.conf` bind `127.0.0.1:5432` & `shared_buffers = 512MB`, `bootstrap-native-db.sql`, `README.md`).
  - Memperbarui `.env.example` dan default `APP_HOST` pada `backend/src/config/app.rs` ke `127.0.0.1` (`DATABASE_URL` -> `127.0.0.1:5432`), memperbarui `infra/scripts/preflight-host-check.sh` untuk memverifikasi cgroups v2 & service native `postgresql`/`nginx`, serta menambahkan pengujian regresi `native_bare_metal_infra_configs_exist_and_enforce_guardrails` di `backend/tests/foundation_integration_test.rs`.
- **File Dibuat / Diubah / Dihapus:**
  - *Dihapus:* `infra/docker-compose.yml`, `infra/backend.Dockerfile`, `infra/Caddyfile`, `infra/postgres/postgresql.conf`.
  - *Dibuat:* `infra/nginx/kawalops.conf`, `infra/systemd/kawalops-backend.service`, `infra/postgres/99-kawalops-tuning.conf`, `infra/postgres/bootstrap-native-db.sql`, `infra/postgres/README.md`.
  - *Diubah:* `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `.env.example`, `infra/scripts/preflight-host-check.sh`, `backend/src/config/app.rs`, `backend/tests/foundation_integration_test.rs`, `openspec/config.yaml`, `openspec/project.md`, `openspec/changes/01-bootstrap-infra-and-rust-skeleton/{proposal.md,design.md,tasks.md,specs/bootstrap-infrastructure/spec.md}`, `openspec/changes/06-web-and-flutter-companion-v1/{proposal.md,design.md,tasks.md,specs/web-dashboard-spa/spec.md}`, `docs/AI_HANDOFF.md`.
- **Hasil Uji & Build:**
  - Audit pencarian kata kunci containerisasi/Caddy pada `infra/`, `backend/`, `.env.example`, dan `01-bootstrap-infra-and-rust-skeleton/` -> `0 matches`.
  - `cargo check --all-targets` -> Exit 0 (`0 errors, 0 warnings`).
  - `cargo test` -> Exit 0 (`6 passed; 0 failed`).
  - `openspec validate --all --strict --no-interactive` -> Exit 0 (`6 passed, 0 failed`).
- **Kendala / Catatan Penting (Blockers):** Tidak ada blocker teknis untuk melanjutkan ke `02-control-plane-auth-rbac` (perhatikan Open Question #7 terkait durasi/kuota masa free-trial saat registrasi tenant baru).

### [2026-12-07 23:49 WIB] — Antigravity (Gemini 4 Carbon)
- **OpenSpec Change ID:** `01-bootstrap-infra-and-rust-skeleton` (Task `1.1` s.d. `4.2` — 13/13 selesai)
- **Ringkasan Perubahan:**
  - Menerima persetujuan eksplisit Project Owner untuk mengeksekusi seluruh Task `1.1` s.d. `4.2` pada `01-bootstrap-infra-and-rust-skeleton` serta mengunci pemilihan driver database Rust pada **`SQLx`**.
  - Membangun orkestrasi `infra/docker-compose.yml` untuk VPS 4 GB RAM (`postgres:16-alpine`, `backend`, `caddy:2-alpine`, dan profil on-demand `scanner-worker` dengan hard limit `concurrency = 1`, `mem_limit: 1024m`, `cpus: 2.0`, `restart: "no"`, serta rotasi log `max-size: 10m`), `infra/backend.Dockerfile`, tuning `infra/postgres/postgresql.conf` (`shared_buffers = 512MB`, `row_security = on`), skrip `infra/scripts/preflight-host-check.sh` (`Swap 4 GB`, `vm.swappiness=10`, `vm.vfs_cache_pressure=50`, alert RAM/Disk 80%), `infra/Caddyfile` (TLS 1.3 + static SPA + proxy `/api/*`, `/agent/*`, `/webhooks/*`), dan `.env.example`.
  - Membangun crate Backend Modular Monolith Rust (`backend/`) 100% mengikuti pohon direktori standar Laravel (`src/bootstrap`, `src/config`, `src/routes`, `src/app/http/{controllers,middleware,requests,resources}`, `src/app/{models,services,jobs}`) menggunakan `Axum 0.7`, `Tokio`, `SQLx 0.8`, `Tower`, `Tracing`, dan `rusty-s3`.
  - Mengimplementasikan endpoint `GET /api/v1/health` berformat seragam `ApiResponse<T>`, helper transaksi RLS `begin_tenant_rls_transaction` (`SELECT set_config('app.current_tenant_id', ..., true)`), layanan `R2PresignService` (validasi ketat TTL 300–900 detik, batas ukuran & allowlist MIME type, isolasi prefix `<tenant_id>/`, anti-path-traversal), worker antrean `FOR UPDATE SKIP LOCKED` dengan penguncian `scanner` `concurrency = 1`, serta job rotasi partisi `MetricsPartitionJob`.
  - Menyusun 3 migrasi PostgreSQL 16 di `backend/database/migrations/`: `20261207000001_init_rls_foundation.sql` (role `kawalops_app` `NOBYPASSRLS`, fungsi `app_current_tenant_id()`, `app_enable_tenant_rls()`), `20261207000002_create_jobs_queue.sql` (indeks `SKIP LOCKED` & unique partial index `idx_jobs_single_active_scanner`), dan `20261207000003_create_partitioned_server_metrics.sql` (partitioned table `server_metrics` + fungsi pemeliharaan & drop retensi >= 7 hari).
- **File Dibuat / Diubah:** `.gitignore`, `.env.example`, `infra/docker-compose.yml`, `infra/backend.Dockerfile`, `infra/Caddyfile`, `infra/postgres/postgresql.conf`, `infra/scripts/preflight-host-check.sh`, `backend/Cargo.toml`, `backend/Cargo.lock`, `backend/src/lib.rs`, `backend/src/main.rs`, `backend/src/bootstrap/{mod.rs,app_state.rs,database.rs,router.rs}`, `backend/src/config/{mod.rs,app.rs,database.rs,storage_r2.rs,belibayar.rs,ai.rs}`, `backend/src/routes/{mod.rs,api.rs,agent_ingest.rs,webhooks.rs}`, `backend/src/app/mod.rs`, `backend/src/app/http/{mod.rs,controllers/mod.rs,controllers/health_controller.rs,middleware/mod.rs,middleware/tenant_rls.rs,requests/mod.rs,requests/presign_request.rs,resources/mod.rs,resources/api_response.rs}`, `backend/src/app/models/{mod.rs,job.rs,server_metric.rs}`, `backend/src/app/services/{mod.rs,r2_presign_service.rs}`, `backend/src/app/jobs/{mod.rs,worker.rs,metrics_partition_job.rs}`, `backend/database/migrations/{20261207000001_init_rls_foundation.sql,20261207000002_create_jobs_queue.sql,20261207000003_create_partitioned_server_metrics.sql}`, `backend/database/seeders/README.md`, `backend/tests/foundation_integration_test.rs`, `openspec/project.md`, `openspec/changes/01-bootstrap-infra-and-rust-skeleton/tasks.md`, `docs/AI_HANDOFF.md`.
- **Hasil Uji & Build:**
  - `docker compose -f infra/docker-compose.yml config --quiet` -> Exit 0 (`DOCKER_COMPOSE_CONFIG_DEFAULT_OK`; profil default & `scanner` valid).
  - `cargo check --all-targets` -> Exit 0 (`Finished dev profile`, 0 errors, 0 warnings; catatan lingkungan Windows: binary Cargo terletak di `%USERPROFILE%\.cargo\bin`).
  - `cargo test` -> Exit 0 (`5 passed; 0 failed` pada `tests/foundation_integration_test.rs`: envelope `/api/v1/health`, error serializer, guardrail `scanner_max_concurrency == 1`, isolasi prefix/TTL/MIME `R2PresignService`, dan embedding migrasi SQLx RLS/SKIP LOCKED/partisi).
  - `openspec validate --all --strict --no-interactive` -> Exit 0 (`6 passed, 0 failed`).
- **Kendala / Catatan Penting (Blockers):**
  - Engine Docker Desktop lokal sedang tidak aktif (`dockerDesktopLinuxEngine` mati) saat sesi ini berlangsung; validasi skema Compose telah lulus penuh dan uji koneksi runtime ke container PostgreSQL 16 hidup disarankan dijalankan pada Change `02` saat menguji integrasi RLS lintas-tenant (`Tenant A` vs `Tenant B`).
  - Sebelum atau saat mengerjakan Change `02-control-plane-auth-rbac`, periksa Open Question #7 (kebijakan masa free-trial/paket default saat registrasi tenant baru).

### [2026-12-07 23:18 WIB] — Antigravity (Gemini 4 Carbon)
- **OpenSpec Change ID:** `fase-0-governance-and-openspec-init` (inisialisasi proposal `01` s.d. `06`)
- **Ringkasan Perubahan:**
  - Membaca penuh dokumen PRD v1.9 (`docs/PRD-KawalOps.md`) tanpa melakukan modifikasi apa pun (hash SHA-256 terjaga identik).
  - Membangun kontrak aturan permanen lintas AI pada `AGENTS.md` dan cerminan aturan workspace Antigravity pada `.antigravity/rules/00-core-constraints.md` (memuat Tech Stack Lock Rust bergaya Laravel, plafon memori VPS 4 GB RAM, Guardrail Keamanan, standar Optimistic vs Pessimistic UX, aturan OpenSpec-Only Execution, dan kewajiban update `docs/AI_HANDOFF.md`).
  - Menginisialisasi repositori Git (`git init`) dan menjalankan `openspec init --tools 'antigravity,codex,agents' --scope project`.
  - Menyusun konteks proyek pada `openspec/project.md` dan `openspec/config.yaml`.
  - Menyusun seluruh artefak perencanaan (`proposal.md`, `specs/<capability>/spec.md`, `design.md`, `tasks.md`) untuk 6 antrean Fase 1 MVP di `openspec/changes/`.
- **File Dibuat / Diubah:** `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `.agents/skills/*` (generated oleh OpenSpec CLI), `openspec/config.yaml`, `openspec/project.md`, `openspec/changes/01-bootstrap-infra-and-rust-skeleton/*`, `openspec/changes/02-control-plane-auth-rbac/*`, `openspec/changes/03-kawalops-agent-readonly/*`, `openspec/changes/04-billing-belibayar-dynamic/*`, `openspec/changes/05-ai-copilot-v1/*`, `openspec/changes/06-web-and-flutter-companion-v1/*`, `docs/AI_HANDOFF.md`.
- **Hasil Uji & Build:** `openspec validate --all --strict --no-interactive` lulus 100% (`Totals: 6 passed, 0 failed`). Tidak ada kode aplikasi yang ditulis sesuai larangan Fase 0.
- **Kendala / Catatan Penting (Blockers):** Eksekusi Fase 1 dihentikan sesuai protokol checkpoint Fase 0 untuk menunggu review, jawaban `OPEN QUESTIONS` (khususnya pemilihan `SQLx` vs `SeaORM` untuk Change `01`), dan persetujuan eksplisit dari Project Owner.

### Templat Entri Baru (Wajib Diisi di Akhir Sesi)

Setiap AI Coding Agent yang menyelesaikan sesi kerja **WAJIB** menambahkan blok laporan berikut tepat di bawah baris tabel terakhir:

```markdown
### [YYYY-MM-DD HH:MM WIB] — [Nama AI Agent & Model, mis: Antigravity Model Neon / OpenAI Codex]
- **OpenSpec Change ID:** `[mis: 01-bootstrap-infra-and-rust-skeleton]`
- **Ringkasan Perubahan:** [Rincian teknis pekerjaan yang telah diselesaikan]
- **File Dibuat / Diubah:** `[Daftar path file yang terpengaruh]`
- **Hasil Uji & Build:** `[Output ringkas cargo check, cargo test, npm run build, atau flutter analyze]`
- **Kendala / Catatan Penting (Blockers):** `[Bug tertunda, ambiguitas logika, atau dependensi persetujuan owner]`
```

## 4. Apa yang Harus Dilakukan Selanjutnya (Actionable Next Steps / Queue)

AI Agent berikutnya wajib mengikuti urutan prioritas eksekusi di bawah ini secara disiplin. Jangan melompat ke fase coding sebelum fondasi repositori divalidasi.

### 4.1 Status Capaian Fondasi & Fase 1 MVP

1. **[SELESAI & DISETUJUI] Fase 0 & Owner Override Native Linux:** `AGENTS.md`, `.antigravity/rules/00-core-constraints.md`, `openspec/project.md`, `openspec/config.yaml`, dan 6 proposal perubahan Fase 1 (`01`..`06`) telah disetujui Project Owner dengan penguncian driver **`SQLx`** serta arsitektur deployment **Native Bare-Metal Linux** (Nginx + systemd + PostgreSQL 16 lokal + `systemd-run` cgroups; dilarang menggunakan Docker/Caddy).
2. **[SELESAI & TERVERIFIKASI — 13/13 Tasks] `01-bootstrap-infra-and-rust-skeleton`:** Konfigurasi Native Bare-Metal Linux (`infra/nginx/kawalops.conf`, `infra/systemd/kawalops-backend.service`, `infra/postgres/`, `infra/scripts/preflight-host-check.sh`, `.env.example`), kerangka crate Backend Rust bergaya Laravel (`SQLx`), `R2PresignService`, dan migrasi fondasi RLS + antrean `jobs` (`SKIP LOCKED`) + partisi `server_metrics` telah selesai dan lulus `cargo check`, `cargo test` (`6/6`), serta `openspec validate --all --strict`.

### 4.2 Tugas Berikutnya untuk AI Coding Agent Selanjutnya (Prioritas Aktif)

1. **[SELESAI & TERVERIFIKASI — 13/13 Task] `02-control-plane-auth-rbac`.** Control Plane dan pengujian lokal tersedia. Verifikasi pengiriman staging masih menunggu konfigurasi penyedia.
2. **[SESI BERIKUTNYA — BATCH B CHANGE 03, 4/11 TASK] `03-kawalops-agent-readonly`.** Lanjutkan kolektor Linux lewat trait platform, diff SBOM, audit CIS, sinkronisasi dan pencocokan CVE, serta installer R2 dengan verifikasi Ed25519. Hubungkan kolektor ke endpoint Batch A dan jalankan uji Linux untuk pergantian file atomik, symlink deny-list, serta RSS. Verifikasi alur Nginx pada staging Native Linux dengan CA dan proxy secret deployment sebelum menutup Change 03.
3. **[TARGET SESI BERIKUTNYA SETELAH CHANGE 03 TERVERIFIKASI] `04-billing-belibayar-dynamic` (0/9 task).** Periksa kesiapan dokumentasi BeliBayar pada pertanyaan #1 sebelum implementasi.
4. **Antrean setelah Change 04** mencakup `05-ai-copilot-v1` (0/8 task) dan `06-web-and-flutter-companion-v1` (0/13 task).

## 5. Struktur Direktori Standar Backend Rust (Gaya Laravel)

Semua AI Coding Agent **WAJIB** mematuhi penataan struktur folder berikut pada direktori `backend/` guna mencegah fragmentasi struktur arsitektur:

```text
backend/
├── Cargo.toml                        # Manifest dependensi Rust (Axum, Tokio, SQLx, Serde, Tower, Tracing)
├── database/
│   ├── migrations/                   # Berkas migrasi skema SQL terurut (tabel, partisi waktu, & RLS policies)
│   └── seeders/                      # Seeder default (paket Lite..Ultra, role RBAC, kanal pembayaran awal)
├── src/
│   ├── main.rs                       # Entry point aplikasi dan listener server
│   ├── bootstrap/                    # Inisialisasi AppState, DB pool, client Cloudflare R2, & scheduler antrean
│   ├── config/                       # Konfigurasi berbasis env (app.rs, database.rs, storage_r2.rs, belibayar.rs, ai.rs)
│   ├── routes/                       # Pemetaan endpoint (api.rs, agent_ingest.rs, webhooks.rs)
│   └── app/
│       ├── http/
│       │   ├── controllers/          # Controller per domain (Auth, Asset, Finding, Billing, Agent, Copilot)
│       │   ├── middleware/           # AuthJwt, TenantRlsContext, RbacGuard, RateLimiter, WebhookSignatureVerifier
│       │   ├── requests/             # DTO dan validasi payload request
│       │   └── resources/            # Serializer penyeragaman respon JSON (ApiResponse<T>)
│       ├── models/                   # Entitas model & query repository (User, Tenant, ServerAgent, Finding, dll.)
│       ├── services/                 # Logika bisnis terisolasi (CveMatcher, BeliBayarFee, R2Presign, SecretRedaction, Copilot)
│       └── jobs/                     # Worker latar belakang berbasis PostgreSQL FOR UPDATE SKIP LOCKED
└── tests/                            # Pengujian integrasi API dan unit testing (cargo test)
```

## 6. Daftar Pertanyaan Terbuka (Open Questions untuk Pemilik Proyek)

Berikut adalah daftar pertanyaan teknis yang memerlukan keputusan dari Project Owner sebelum modul terkait diimplementasikan:

1. **Dokumentasi Spesifik & Skema Potongan Biaya BeliBayar (Blocker `04-billing-belibayar-dynamic`):** Mohon sediakan spesifikasi teknis resmi endpoint REST API, struktur sinkronisasi kanal pembayaran aktif, parameter payload pembuatan checkout, algoritma verifikasi signature webhook dari `https://app.belibayar.id`, serta konfirmasi apakah kanal BeliBayar memakai fitur *fee pass-through* bawaan atau pemotongan saldo bruto yang mengharuskan rumus *gross-up*.
2. **[TERJAWAB / DIKUNCI — 7 Des 2026] Pemilihan Driver Akses Data Rust (`SQLx` vs `SeaORM`):** Project Owner mengunci penggunaan **`SQLx`** (*compile-time/typed query* murni, overhead RAM minimal untuk VPS 4 GB, dan kontrol eksplisit `SET LOCAL app.current_tenant_id` untuk PostgreSQL RLS). Telah diimplementasikan pada `01-bootstrap-infra-and-rust-skeleton`.
3. **Penyedia & Model External LLM API (Blocker `05-ai-copilot-v1`):** Konfirmasi provider, nama model spesifik, dan kredensial External LLM API untuk AI Security Copilot Modul G (default yang dirujuk di PRD: Google Gemini Flash API dengan klausul *Zero Data Retention*).
4. **Kredensial Layanan Pihak Ketiga — R2, SMTP/Email, & FCM (Blocker Pengujian Staging `01`, `02`, `06`):** Ketersediaan konfigurasi bucket privat Cloudflare R2 (Account ID, Access Key, Secret Key, Bucket Name), penyedia pengiriman Email transaksional (SMTP/API) untuk notifikasi insiden Fase 1, serta berkas konfigurasi Firebase (`google-services.json` & Service Account FCM) untuk push notification Flutter Android.
5. **Konvensi Nama Berkas PRD di Repositori (`docs/PRD-KawalOps.md` vs `docs/PRD.md`):** Saat ini berkas PRD v1.9 di direktori `docs/` bernama `docs/PRD-KawalOps.md` (beserta `docs/PRD-KawalOps.pdf`). Demi mematuhi larangan mutlak memodifikasi berkas PRD, berkas tersebut tidak diubah atau diganti namanya pada Fase 0. Mohon konfirmasi apakah nama `docs/PRD-KawalOps.md` dipertahankan sebagai nama kanonis atau perlu disalin/di-rename menjadi `docs/PRD.md` dengan atribut *read-only*.
6. **[TERJAWAB — 8 Des 2026] Platform MVP.** Rust untuk Linux x86_64 dan aarch64 pada Ubuntu, Debian, RHEL/Rocky Linux, dan Amazon Linux. Telemetri, SBOM, dan CIS dipisah melalui trait platform. Windows Server dijadwalkan pada Fase 2/3.
7. **[TERJAWAB — 8 Des 2026] Trial dan identitas lintas tenant.** Trial 14 hari tanpa kartu, satu kali per organisasi, dengan satu Owner, satu server Agent read-only, satu domain terverifikasi, satu target API, dua scan eksternal total dengan prioritas terendah, tanpa scan mobile, lima kueri AI total, retensi metrik tujuh hari, dan tanpa ekspor PDF kepatuhan. Setelah kedaluwarsa tanpa checkout, tenant masuk mode baca-saja. Identitas email dan MFA bersifat global. Role berasal dari keanggotaan tenant aktif dan pergantian tenant memvalidasi keanggotaan sebelum menerbitkan JWT tujuan.
8. **[TERJAWAB — 8 Des 2026] Transport MVP.** HTTPS REST terkompresi (gzip/zstd) via Nginx. Enrollment pertama menggunakan token sekali pakai melalui TLS 1.3. Rotasi dan ingestion mewajibkan mTLS.
9. **Fase verifikasi DNS TXT/HTTP untuk aset eksternal.** Proposal 02 menempatkan probe verifikasi untuk pemindaian eksternal aktif di luar cakupannya. Konfirmasi perubahan cakupan jika endpoint tersebut perlu dimajukan.

10. **[TERJAWAB — 8 Des 2026] Lifecycle kredensial agent dan ambang Offline.** Sertifikat klien berlaku 30 hari. Rotasi dimulai saat sisa waktu paling lama tujuh hari dan pasangan sertifikat serta kunci baru ditulis secara atomik. Sertifikat lama dicabut ketika sertifikat baru terkonfirmasi aktif atau setelah masa tenggang maksimal lima menit. Token berlaku 15 menit dan sekali pakai. Tiga interval heartbeat terlewat mengubah server aktif menjadi Offline dan memicu alert.
