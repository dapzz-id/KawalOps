# AGENTS.md — Tata Kelola & Kontrak Arsitektur Lintas AI Coding Agent (KawalOps)

> **Cakupan Berlaku:** Mengikat seluruh AI Coding Agent (Antigravity Carbon/Neon, OpenAI Codex, Claude Code, dan agen otonom lainnya) pada seluruh direktori repositori **KawalOps**.

---

## 1. Protokol Awal Sesi (Mandatory Pre-Flight Check)

Sebelum melakukan analisis kode, menjalankan generator, atau mengubah berkas apa pun, setiap AI Agent **WAJIB** membaca secara berurutan:
1. `AGENTS.md` (berkas ini) dan `.antigravity/rules/00-core-constraints.md`.
2. `openspec/project.md` serta dokumen proposal/spesifikasi aktif di `openspec/changes/<change-id>/`.
3. `docs/AI_HANDOFF.md` (khususnya Bagian 2 Konteks Terkunci, Bagian 3 Changelog, Bagian 4 Antrean Kerja, dan Bagian 6 Open Questions).
4. Dokumen PRD v1.9 (`docs/PRD-KawalOps.md` / `docs/PRD.md`) hanya bila diinstruksikan eksplisit sebagai referensi bisnis & fungsional.

---

## 2. Aturan Mutlak (Hard Constraints — Non-Negotiable)

1. **PRD BERSIFAT READ-ONLY (IMMUTABLE):**
   - **DILARANG KERAS** mengubah, menimpa, mengganti nama, atau menghapus berkas PRD (`docs/PRD.md`, `docs/PRD-KawalOps.md`, maupun `docs/PRD-KawalOps.pdf`).
2. **OPENSPEC-ONLY EXECUTION:**
   - **DILARANG** menulis kode sumber aplikasi (Rust, React, Flutter, konfigurasi infra Nginx/systemd, atau migrasi SQL) tanpa change proposal di `openspec/changes/<change-id>/` yang telah direview dan **disetujui secara eksplisit** oleh *Project Owner*.
   - Kerjakan antrean dengan disiplin **"Satu OpenSpec Change per Sesi Kerja"** secara berurutan. Perbarui checklist `tasks.md` hanya setelah terverifikasi oleh perintah uji nyata (`cargo check`, `cargo test`, `npm run build`, `flutter analyze`, `openspec validate`).
3. **OWNER OVERRIDE — NATIVE BARE-METAL LINUX (TANPA DOCKER & TANPA CADDY):**
   - Berdasarkan persetujuan eksplisit *Project Owner*, deployment Bootstrap VPS 4 GB menggunakan **Native Bare-Metal Linux** karena seluruh runtime (Rust, Node, npm, Nginx, dan PostgreSQL 16) telah terpasang langsung di OS.
   - **DILARANG KERAS** membuat atau menggunakan `Docker`, `Docker Compose`, `Dockerfile`, maupun `Caddy` untuk Backend Rust, Frontend React, PostgreSQL, maupun Scanner Worker.
4. **NOL INISIATIF DI LUAR SPESIFIKASI (ZERO SCOPE CREEP):**
   - **DILARANG** menambahkan fitur, endpoint, skema tabel, crate/package eksternal, atau infrastruktur di luar cakupan spesifikasi OpenSpec aktif.
   - Apabila terdapat detail teknis yang belum spesifik atau ambigu, **JANGAN MENGARANG ASUMSI**. Catat pertanyaan tersebut di Bagian 6 (`OPEN QUESTIONS`) pada `docs/AI_HANDOFF.md` dan tunggu keputusan *Project Owner*.

---

## 3. Tech Stack Terkunci & Struktur Direktori Baku

Seluruh komponen teknologi di bawah ini telah dikunci (PRD v1.9 + Owner Override Native Bare-Metal Linux) dan **DILARANG** diganti:

| Lapisan | Teknologi & Konfigurasi Terkunci |
| :--- | :--- |
| **Backend Modular Monolith** | **Rust** (`Axum` + `Tokio` + **`SQLx`** + `Serde` + `Tower` + `Tracing`) dalam satu release binary (`cargo build --release`, ~50–120 MB RAM) dikelola oleh **systemd** (`kawalops-backend.service`, `MemoryMax=256M`) dengan **struktur folder standar Laravel** di `backend/`. |
| **Database & Job Queue** | **PostgreSQL 16 Native (Lokal OS)** di `127.0.0.1:5432` (Row-Level Security / RLS isolasi multi-tenant, Table Partitioning pada `server_metrics`, dan Transactional Job Queue via `FOR UPDATE SKIP LOCKED`). **Dilarang** menambah Redis, RabbitMQ, NATS, atau ClickHouse di Fase Bootstrap. |
| **Infrastruktur Bootstrap** | Single VPS Ubuntu 24.04 LTS Native Bare-Metal (4 GB RAM, 4 vCPU, 40 GB NVMe + 4 GB Swap `vm.swappiness=10`, `vm.vfs_cache_pressure=50`), tanpa container engine, dikelola via **systemd** + `journald` / `logrotate`. |
| **Ephemeral Scanner Worker** | Isolasi native Linux via **`systemd-run`** (cgroups v2) dengan batas keras **`concurrency = 1`**, `MemoryMax=1G`, `CPUQuota=200%` (0 MB saat idle, maks. 1 GB saat aktif pada Fase 2). |
| **Object Storage** | **Cloudflare R2** (S3-compatible, bucket *strictly private*, Direct Presigned URL TTL 5–15 menit, isolasi prefix `tenant_id/`, Lifecycle Policy auto-delete 24 jam untuk upload biner scan `.apk`/`.ipa`). |
| **Reverse Proxy & Web SPA** | **Nginx Native** (TLS 1.3) + **React Vite Static SPA** (`frontend/dist`) + **Tailwind CSS** + **TanStack Query** (tanpa Next.js / Node.js SSR server, tanpa Caddy). |
| **Mobile Companion App** | **Flutter** Android-first (`Riverpod`, `Dio`, `Skeletonizer`, `Firebase Cloud Messaging / FCM`, `flutter_secure_storage` Android Keystore, `.aab` < 25 MB dengan `--obfuscate --split-debug-info`, Android 8.0 / API 26+). Model **B2B Companion App** patuh Google Play Billing & Dual-Use Policy. |
| **Server Security Agent** | `kawalops-agent` single static binary (< 30 MB RAM, < 2% CPU rata-rata, instalasi < 2 menit), *outbound-only* HTTPS/gRPC mTLS, default `--mode=readonly`, opt-in lokal `--mode=remediate-allowlisted` dengan *Allowlisted Playbooks* terkompilasi & *code-signed*, serta *hardcoded file deny-list*. |
| **Payment Gateway** | **BeliBayar** (`https://app.belibayar.id`), **Web Checkout Only**. Biaya admin dinamis per kanal pembayaran ditanggung 100% oleh pembeli, dikalkulasi *server-side* di Backend Rust, diverifikasi via webhook cryptographic signature, kecocokan nominal, dan idempotency key. |
| **AI Security Copilot** | External Managed LLM API (*Zero Data Retention*, 0 MB RAM VPS) + Deterministic Secret Redaction Pipeline (DLP lokal) + validasi skema output JSON ketat + PostgreSQL Semantic Cache + kuota query per tier paket. |

### 3.1 Struktur Folder Standar Backend Rust (Gaya Laravel — Wajib Dipatuhi)

```text
backend/
├── Cargo.toml                        # Manifest crate Rust (Axum, Tokio, SQLx, Serde, Tower, Tracing)
├── database/
│   ├── migrations/                   # Migrasi SQL berurutan (skema tabel, partisi waktu, & policy RLS)
│   └── seeders/                      # Data awal (5 tier paket Lite..Ultra, role RBAC, kanal pembayaran)
├── src/
│   ├── lib.rs                        # Ekspor modul publik untuk binary & integration tests
│   ├── main.rs                       # Entry point binary & HTTP listener (127.0.0.1:8080 di balik Nginx)
│   ├── bootstrap/                    # Inisialisasi AppState, DB pool, R2 client, & background job runner
│   ├── config/                       # Konfigurasi env tervalidasi (app.rs, database.rs, storage_r2.rs, belibayar.rs, ai.rs)
│   ├── routes/                       # Definisi routing (api.rs, agent_ingest.rs, webhooks.rs)
│   └── app/
│       ├── http/
│       │   ├── controllers/          # Handler tipis per domain (Health, Auth, Asset, Finding, Billing, Agent, Copilot)
│       │   ├── middleware/           # AuthJwt, TenantRlsContext, RbacGuard, RateLimiter, WebhookSignatureVerifier
│       │   ├── requests/             # DTO & validasi input request
│       │   └── resources/            # Transformasi output JSON seragam (ApiResponse<T>)
│       ├── models/                   # Entitas domain & akses repositori database
│       ├── services/                 # Logika bisnis murni (CveMatcher, BeliBayarFee, R2Presign, SecretRedaction, Copilot)
│       └── jobs/                     # Worker antrean PostgreSQL (FOR UPDATE SKIP LOCKED)
└── tests/                            # Integration & unit tests (cargo test)
```

---

## 4. Anggaran Memori & Disk VPS 4 GB (Anti-OOM Budget — Native Bare-Metal)

Setiap desain layanan, query database, dan unit systemd wajib menjaga total konsumsi memori jauh di bawah plafon **4 GB RAM**:
- **OS Ubuntu 24.04 LTS Native (tanpa overhead container daemon):** ~250–300 MB RAM (+ 4 GB Swap `vm.swappiness=10`, `vm.vfs_cache_pressure=50`).
- **Nginx Native + React Static SPA (`frontend/dist`):** ~30–50 MB RAM.
- **Backend Rust Modular Monolith (`kawalops-backend.service`):** ~50–120 MB RAM (batas keras systemd `MemoryMax=256M`).
- **PostgreSQL 16 Native (Data + Partitioned Metrics + Queue + Semantic Cache):** ~800 MB – 1 GB RAM (`shared_buffers = 512MB`).
- **Ephemeral Scanner Worker (`systemd-run` cgroups pada Fase 2):** 0 MB saat idle; maks. **1024 MB RAM (`MemoryMax=1G`) & 2 vCPU (`CPUQuota=200%`)** (`concurrency = 1`).
- **Total Target:** Idle **~1,1–1,4 GB RAM**, Peak (1 scan aktif) **~2,1–2,5 GB RAM**.
- **Offloading Disk 40 GB NVMe:** Dilarang menyimpan file upload pengguna (`.apk`/`.ipa`, skema OpenAPI/Postman), laporan PDF, biner installer agent, atau arsip backup di filesystem lokal VPS. Gunakan Direct Presigned URL ke Cloudflare R2.

---

## 5. Guardrail Keamanan, Privasi & Kepatuhan (Security-by-Design)

1. **Isolasi Multi-Tenant (PostgreSQL RLS):** Setiap request berautentikasi wajib menyetel konteks `tenant_id` pada sesi transaksi PostgreSQL melalui middleware `TenantRlsContext`. Koneksi aplikasi wajib menggunakan role non-superuser (`NOBYPASSRLS`).
2. **Verifikasi Kepemilikan Target (Anti-Abuse):** Pemindaian eksternal wajib ditolak di level backend kecuali target domain/IP telah terverifikasi via DNS TXT Record, HTTP file token, atau Server Agent aktif.
3. **Keamanan Agent & Anti-RCE:**
   - Default instalasi wajib `--mode=readonly`. Mode `--mode=remediate-allowlisted` hanya bisa diaktifkan secara lokal di host klien (tidak boleh diaktifkan dari cloud).
   - **Dilarang keras** membuat fitur upload skrip bebas atau *arbitrary remote shell* (RCE). Remediasi hanya memetakan ID Playbook terkompilasi & *code-signed* (`pkg.upgrade`, `ssh.harden`, `nginx.headers`, `firewall.rule`, `service.restart`) dengan validasi sintaks/dry-run (`sshd -t`, `nginx -t`, anti-lockout port SSH), snapshot lokal, HITL Approval + MFA, dan auto-rollback.
   - **Hardcoded File Deny-List:** Agent wajib menolak pembacaan `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `~/.ssh/*`, `*.env`, `*.pem`, `*.key`, `/var/lib/postgresql/*`, `/var/lib/mysql/*`, `~/.aws/*`, `~/.gcp/*`, kode sumber aplikasi, dan data PII klien.
4. **AI Guardrail & UU PDP:** Seluruh payload metadata temuan wajib melewati *Deterministic Secret Redaction Pipeline* (menyensor API key, JWT, password, IP internal privat bila perlu, dan PII) sebelum dikirim ke External LLM API (*Zero Data Retention*). Output LLM wajib divalidasi dengan skema JSON ketat (anti-prompt injection).
5. **Integritas Billing BeliBayar & Kepatuhan Google Play:**
   - Seluruh kalkulasi biaya admin kanal pembayaran wajib dihitung *server-side* di Backend Rust (mendukung *fee pass-through* `Harga + (Harga * r) + F` dan *gross-up* `ceil((Harga + F) / (1 - r))`) dan ditampilkan transparan sebelum pembayaran.
   - Webhook BeliBayar wajib memvalidasi cryptographic signature, kesesuaian nominal tagihan, dan idempotency key dalam transaksi database atomik.
   - Aplikasi Flutter Android **dilarang keras** memuat modul scanner lokal, kode eksploitasi, maupun alur/tautan checkout langganan web (murni B2B Companion App).

---

## 6. Standar UX: Optimistic UI vs Pessimistic Confirmation

- **Optimistic UI (Target Respon < 50 ms + Auto-Rollback & Toast Retry/Undo):**
  - Gunakan hanya untuk interaksi operasional berisiko rendah & frekuensi tinggi: ubah status triage temuan (`Open`, `In Progress`, `Resolved`, `False Positive`), mute/pin notifikasi, filter/tag/label aset, preferensi tema, dan pembersihan badge notifikasi.
- **Pessimistic Confirmation (WAJIB Tunggu Respons Otoritatif Backend Rust + Loading Spinner):**
  - Gunakan untuk seluruh aksi berdampak keamanan, akses, finansial, atau destruktif: verifikasi kepemilikan domain/IP, pencabutan sertifikat/token mTLS Agent, persetujuan/eksekusi Allowlisted Remediation (HITL + MFA), perubahan role RBAC/MFA/Accepted Risk kritis, penghapusan aset permanen, serta proses checkout pembayaran BeliBayar.
- **Standar Loading & Progres:**
  - Wajib memakai **Skeleton Shimmer** (CLS < 0,1; dilarang memakai *full-page blocking spinner* pada pemuatan halaman awal), **Top Progress Bar**, **Determinate Upload Progress Bar (0–100%)** untuk upload R2, dan **Multi-Stage Queue Stepper** transparan untuk antrean scan `concurrency = 1`.

---

## 7. Protokol Wajib Update `docs/AI_HANDOFF.md` (End-of-Session Protocol)

Sebelum mengakhiri sesi kerja atau menyerahkan tugas ke agen/manusia berikutnya, AI Agent **WAJIB**:
1. Memperbarui tabel riwayat dan menambahkan blok laporan sesi terbaru pada **Bagian 3 (Log Perubahan Terbaru oleh AI)** di `docs/AI_HANDOFF.md` menggunakan format baku (Tanggal/Jam WIB, Nama Agent & Model, OpenSpec Change ID, Ringkasan Perubahan faktual, File Dibuat/Diubah, Hasil Uji & Build aktual, dan Blockers).
2. Memperbarui status antrean kerja pada **Bagian 4 (Actionable Next Steps)** sesuai capaian yang benar-benar sudah selesai dan tervalidasi.
3. Mencatat setiap ambiguitas baru atau kebutuhan kredensial/keputusan arsitektur pada **Bagian 6 (Open Questions)** tanpa membuat asumsi sepihak.
