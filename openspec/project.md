# Project Context: KawalOps (PRD v1.9 + Owner Override Native Bare-Metal Linux)

## 1. Tujuan & Visi Produk

**KawalOps** adalah platform SaaS *Continuous Threat Exposure Management (CTEM)*, *Vulnerability Assessment* (Jaringan, Web, API, Mobile), dan *Server Health/Security Monitoring* multi-tenant untuk pasar UKM, Mid-Market, dan Enterprise di Indonesia serta Asia Tenggara.

Nilai inti KawalOps:
- **Korelasi Eksternal + Internal:** Mengkorelasikan hasil pemindaian permukaan serangan eksternal dengan telemetri internal dari `kawalops-agent` untuk memangkas *false positive* (target < 5% pada temuan High/Critical).
- **UX Modern & Actionable Remediation:** Instalasi agent satu baris (< 2 menit, < 30 MB RAM), antarmuka responsif (Optimistic UI < 50 ms + Skeleton Shimmer), panduan remediasi kontekstual via AI Security Copilot, dan Opt-In Safe Remediation berbasis *Allowlisted Playbooks*.
- **Kepatuhan Lokal & Harga Transparan:** Pemetaan kepatuhan terhadap **UU PDP**, standar **OJK/BI**, dan **ISO 27001** dengan 5 tier langganan Rupiah (`Lite` s.d. `Ultra`) melalui payment gateway **BeliBayar** (Web Checkout Only).
- **Positioning Produk:** Solusi *Continuous Automated Security & Vulnerability Testing* (bukan pengganti total pentest manual), siap terintegrasi dengan modul add-on **PTaaS** (*Penetration Testing as a Service*).

---

## 2. Tata Kelola Dokumen & Aturan Imutabilitas

1. **Sumber Kebenaran Bisnis (READ-ONLY / IMMUTABLE):** `docs/PRD-KawalOps.md` / `docs/PRD.md` (Versi 1.9, 6 Desember 2026). Dilarang keras mengubah, menimpa, atau menghapus berkas PRD.
2. **Owner Override Infrastruktur (7 Desember 2026 — Mengikat Seluruh Agen):** Deployment Bootstrap VPS 4 GB beralih penuh ke **Native Bare-Metal Linux** (**Nginx** + **systemd** + **PostgreSQL 16 lokal** + **`systemd-run` cgroups**). **DILARANG** menggunakan Docker, Docker Compose, Dockerfile, maupun Caddy.
3. **Kontrak AI Coding Agent:** `AGENTS.md` dan `.antigravity/rules/00-core-constraints.md`.
4. **Jembatan Memori Antar-Sesi:** `docs/AI_HANDOFF.md` (wajib dibaca di awal sesi dan wajib diperbarui di akhir sesi; seluruh ambiguitas wajib dicatat pada `OPEN QUESTIONS`, dilarang mengarang asumsi).
5. **OpenSpec-Only Execution:** Tidak ada penulisan kode aplikasi tanpa proposal & spesifikasi tervalidasi di `openspec/changes/<change-id>/` yang telah disetujui secara eksplisit oleh *Project Owner*.

---

## 3. Tech Stack Terkunci (Zero Substitution Policy)

### 3.1 Backend Modular Monolith
- **Bahasa & Runtime:** **Rust** (`Axum` + `Tokio` + **`SQLx`** [dikunci Project Owner] + `Serde` + `Tower` + `Tracing`), dikompilasi menjadi single release binary (`cargo build --release`, ~50–120 MB RAM) dan dijalankan sebagai layanan native **systemd** (`kawalops-backend.service`, `MemoryMax=256M`, bind `127.0.0.1:8080`).
- **Arsitektur Kode:** Modular Monolith dengan **struktur folder standar Laravel** (Controllers, Middleware, Requests, Resources, Models, Services, Jobs, Routes, Config, Bootstrap, Migrations, Seeders).

### 3.2 Database, Time-Series & Job Queue
- **Engine Tunggal:** **PostgreSQL 16 Native (Lokal OS)** di `127.0.0.1:5432` (tuned `shared_buffers = 512MB`, alokasi ~800 MB – 1 GB RAM).
- **Multi-Tenancy:** Isolasi logis wajib menggunakan **Row-Level Security (RLS)** berbasis `tenant_id` pada setiap transaksi melalui role aplikasi non-superuser (`kawalops_app` `NOBYPASSRLS`).
- **Metrik & Antrean:** **Table Partitioning** untuk data deret waktu (`server_metrics`, retensi mentah 7–14 hari di VPS Bootstrap) dan **Transactional Job Queue** internal menggunakan `FOR UPDATE SKIP LOCKED` (tanpa Redis, RabbitMQ, NATS, atau ClickHouse di Fase Bootstrap).

### 3.3 Infrastruktur Bootstrap & Plafon Ketat VPS 4 GB RAM (Native Bare-Metal Linux)
Seluruh komponen Fase 1 (MVP) dan Fase 2 berjalan langsung secara native tanpa overhead containerisasi di atas **Single VPS (Ubuntu 24.04 LTS Minimal, 4 GB RAM, 4 vCPU, 40 GB NVMe + 4 GB Swap `vm.swappiness=10`, `vm.vfs_cache_pressure=50`)**:

| Komponen Layanan | Plafon RAM & CPU | Catatan Operasional Native Linux |
| :--- | :--- | :--- |
| **OS Ubuntu 24.04 LTS + systemd** | ~250–300 MB RAM | Swap 4 GB (`vm.swappiness=10`, `vm.vfs_cache_pressure=50`), tanpa container daemon, rotasi log via `journald` & `logrotate`. |
| **Nginx Native + React Static SPA** | ~30–50 MB RAM | TLS 1.3, menyajikan `frontend/dist` & reverse proxy ke `127.0.0.1:8080`, tanpa Node.js SSR / tanpa Caddy. |
| **Backend Rust (`kawalops-backend.service`)** | ~50–120 MB RAM (`MemoryMax=256M`) | Single release binary non-root, `Restart=always`, Control Plane API, Ingestion, Webhook & Queue Runner. |
| **PostgreSQL 16 Native (`127.0.0.1:5432`)** | ~800 MB – 1 GB RAM | `shared_buffers = 512MB`, RLS + Partitioned Metrics + Queue `SKIP LOCKED` + Semantic Cache. |
| **Ephemeral Scanner Worker (Fase 2)** | 0 MB idle; maks. **1024 MB RAM / 2 vCPU** | Isolasi native Linux `systemd-run` cgroups (`MemoryMax=1G`, `CPUQuota=200%`), **`concurrency = 1`**, unit transien otomatis bersih pasca-scan. |
| **Cloudflare R2 (Object Storage)** | 0 MB RAM & 0 GB Disk VPS | Bucket *strictly private*, Direct Presigned URL (TTL 5–15 menit), prefix `tenant_id/`, Lifecycle auto-delete 24 jam untuk upload biner sementara (`.apk`/`.ipa`). |
| **Total Anggaran Memori VPS** | **Idle: ~1,1–1,4 GB / Peak: ~2,1–2,5 GB** | Menyisakan buffer ekstra aman di bawah batas fisik 4 GB RAM untuk melayani 50–150 active agents. |

### 3.4 Frontend Web Dashboard
- **Stack:** **React (Vite Static SPA)** di `frontend/` (`frontend/dist`) + **Tailwind CSS** + **TanStack Query** (Stale-While-Revalidate / SWR caching), disajikan langsung oleh **Nginx** native.
- **UX & Perceived Performance:** Optimistic UI (< 50 ms + auto-rollback) khusus aksi berisiko rendah; Pessimistic Confirmation untuk aksi kritis keamanan/billing; Skeleton Shimmer (CLS < 0,1, tanpa full-page blocking spinner); Determinate Progress Bar untuk direct upload R2; Multi-Stage Scan Queue Stepper.

### 3.5 Mobile Companion App (Android-First)
- **Stack:** **Flutter** (Dart, `Riverpod`, `Dio`, `Skeletonizer`, `Firebase Cloud Messaging / FCM`, `flutter_secure_storage` berbasis Android Keystore).
- **Target Build:** Android App Bundle (`.aab` < 25 MB, Android 8.0 / API 26+, cold start < 2 detik, wajib `--obfuscate --split-debug-info`), siap dikompilasi ke iOS pada Fase 3.
- **Kepatuhan Google Play Store:** Diposisikan tegas sebagai **B2B Server Monitoring & Security Posture Companion App**. Tidak menjalankan scanner/eksploitasi di perangkat ponsel (*Dual-Use Policy*) dan tidak memuat fitur/tautan checkout langganan web di dalam aplikasi Android (*Google Play Billing Policy*).

### 3.6 KawalOps Server Security Agent (`kawalops-agent`)
- **Profil Biner:** Single static binary (< 30 MB RAM, < 2% CPU rata-rata, instalasi 1 baris < 2 menit) untuk Linux (Ubuntu, Debian, RHEL/Rocky, Amazon Linux) dan Windows Server.
- **Komunikasi & Keamanan:** *Outbound-only* via HTTPS/gRPC dengan **Mutual TLS (mTLS)** dan rotasi sertifikat otomatis.
- **Mode Dua Tingkat:**
  1. Default: `--mode=readonly` (telemetri kesehatan CPU/RAM/Disk, inventaris paket/SBOM, audit CIS Benchmarks, FIM).
  2. Opt-In Lokal: `--mode=remediate-allowlisted` (hanya bisa diaktifkan lokal di server klien, tidak bisa dari cloud; hanya mengeksekusi *Allowlisted Playbooks* terkompilasi & *code-signed*: `pkg.upgrade`, `ssh.harden`, `nginx.headers`, `firewall.rule`, `service.restart`; nol RCE / nol upload skrip bebas).
- **Hardcoded File Deny-List:** Blokir permanen pembacaan `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `~/.ssh/*`, `*.env`, `*.pem`, `*.key`, `/var/lib/postgresql/*`, `/var/lib/mysql/*`, `~/.aws/*`, `~/.gcp/*`, source code, dan data PII.

### 3.7 Payment Gateway & Model Paket (BeliBayar)
- **Provider:** **BeliBayar** (`https://app.belibayar.id`), **Web Dashboard Checkout Only**.
- **5 Tier Paket Langganan (Bulanan & Tahunan Diskon 20%):**
  - `Lite`: Rp 150.000/bln (Rp 1.440.000/thn) — 2 Server Agent, 1 Domain, 1 Mobile Scan/bln, 20 query AI/bln, 1 User.
  - `Standar`: Rp 300.000/bln (Rp 2.880.000/thn) — 5 Server Agent, 3 Domain, 3 Mobile Scan/bln, 75 query AI/bln, maks. 10 remediasi/bln, 3 User.
  - `Plus`: Rp 600.000/bln (Rp 5.760.000/thn) — 12 Server Agent, 8 Domain, 10 Mobile Scan/bln, 250 query AI/bln, Unlimited Allowlisted Remediation, 5 User.
  - `Pro`: Rp 1.500.000/bln (Rp 14.400.000/thn) — 35 Server Agent, 25 Domain, 30 Mobile Scan/bln, 800 query AI/bln, 2-Person Approval, 15 User.
  - `Ultra`: Rp 3.000.000/bln (Rp 28.800.000/thn) — 80 Server Agent, 60 Domain, 100 Mobile Scan/bln, 2.000 query AI/bln, Custom Allowlist Review, Unlimited User + SSO/SAML.
- **Kalkulasi Biaya Admin Dinamis (100% Ditanggung Pembeli, Server-Side di Rust):**
  - Mode *Fee Pass-Through*: `Total Bayar = Harga Paket + (Harga Paket * r) + F`
  - Mode *Gross-Up* (agar penerimaan bersih merchant tetap 100% Harga Paket): `Total Bayar = ceil((Harga Paket + F) / (1 - r))`
- **Keamanan Webhook:** Verifikasi signature kriptografis, kecocokan nominal tagihan, dan idempotency key sebelum aktivasi langganan otomatis.

### 3.8 AI Security Copilot
- **Arsitektur:** External Managed LLM API (*Zero Data Retention*, 0 MB RAM di VPS) + **Deterministic Secret Redaction Pipeline** (DLP lokal penyensoran API key, JWT, password, PII sesuai UU PDP) + validasi output skema JSON ketat (anti-*prompt injection*) + **PostgreSQL Semantic Cache** lintas tenant untuk panduan CVE umum.

---

## 4. Pohon Direktori Baku Repositori & Backend Rust Bergaya Laravel

Seluruh implementasi wajib mengikuti struktur direktori berikut tanpa penyimpangan:

```text
KawalOps/
├── AGENTS.md                             # Kontrak aturan lintas AI Coding Agent
├── .antigravity/
│   └── rules/00-core-constraints.md      # Aturan sinkron workspace Antigravity
├── .env.example                          # Templat environment Native Bare-Metal (PostgreSQL 127.0.0.1:5432)
├── docs/
│   ├── PRD-KawalOps.md                   # PRD v1.9 (READ-ONLY / IMMUTABLE)
│   └── AI_HANDOFF.md                     # Memori lintas sesi, Changelog, & Open Questions
├── openspec/
│   ├── config.yaml                       # Konfigurasi schema & aturan OpenSpec
│   ├── project.md                        # Konteks arsitektur proyek (berkas ini)
│   ├── specs/                            # Spesifikasi kapabilitas utama
│   └── changes/                          # Proposal perubahan terisolasi (01..06)
├── infra/                                # Konfigurasi Native Bare-Metal Linux (TANPA Docker & TANPA Caddy)
│   ├── nginx/kawalops.conf               # Reverse proxy Nginx TLS 1.3 + static serving frontend/dist
│   ├── systemd/kawalops-backend.service  # Unit systemd Backend Rust (non-root, MemoryMax=256M)
│   ├── postgres/                         # Drop-in tuning PostgreSQL 16 native & SQL bootstrap roles
│   └── scripts/preflight-host-check.sh   # Pemeriksaan pra-jalan Swap 4 GB, sysctl, & layanan native
├── backend/                              # Backend Modular Monolith Rust (Gaya Laravel)
│   ├── Cargo.toml                        # Axum, Tokio, SQLx, Serde, Tower, Tracing, rusty-s3
│   ├── database/
│   │   ├── migrations/                   # SQL migrations (tabel, partisi server_metrics, RLS policies)
│   │   └── seeders/                      # Seeder tier paket Lite..Ultra, role RBAC, kanal pembayaran
│   ├── src/
│   │   ├── lib.rs                        # Ekspor modul publik crate
│   │   ├── main.rs                       # Entry point & server listener (127.0.0.1:8080)
│   │   ├── bootstrap/                    # AppState, DB pool, R2 client, router, & job queue runner
│   │   ├── config/                       # app.rs, database.rs, storage_r2.rs, belibayar.rs, ai.rs
│   │   ├── routes/                       # api.rs, agent_ingest.rs, webhooks.rs
│   │   └── app/
│   │       ├── http/
│   │       │   ├── controllers/          # Health, Auth, Asset, Finding, Billing, Agent, Copilot controllers
│   │       │   ├── middleware/           # AuthJwt, TenantRlsContext, RbacGuard, RateLimiter, WebhookSignatureVerifier
│   │       │   ├── requests/             # DTO & validasi payload request
│   │       │   └── resources/            # Serializer JSON seragam (ApiResponse<T>)
│   │       ├── models/                   # Entitas & query repository (User, Tenant, ServerAgent, Finding, dll.)
│   │       ├── services/                 # CveMatcher, BeliBayarFee, R2Presign, SecretRedaction, Copilot
│   │       └── jobs/                     # Worker antrean PostgreSQL (FOR UPDATE SKIP LOCKED)
│   └── tests/                            # Pengujian unit & integrasi (cargo test)
├── agent/                                # Crate/modul binary statis kawalops-agent (< 30 MB RAM)
├── frontend/                             # React Vite SPA (frontend/dist) + Tailwind CSS + TanStack Query
└── mobile/                               # Flutter Android-first Companion App (Riverpod, Dio, FCM)
```

---

## 5. Urutan Eksekusi Fase 1 (MVP) via OpenSpec

Implementasi Fase 1 dieksekusi berurutan satu change per sesi kerja:
1. `01-bootstrap-infra-and-rust-skeleton` *(Selesai & Diselaraskan ke Native Bare-Metal Linux)*
2. `02-control-plane-auth-rbac` *(Target Aktif Berikutnya)*
3. `03-kawalops-agent-readonly`
4. `04-billing-belibayar-dynamic`
5. `05-ai-copilot-v1`
6. `06-web-and-flutter-companion-v1`
