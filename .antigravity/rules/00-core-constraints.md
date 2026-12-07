---
description: Aturan inti workspace Antigravity untuk proyek SaaS KawalOps (cerminan sinkron AGENTS.md, PRD v1.9, & Owner Override Native Linux)
---

# KawalOps — Core Workspace Constraints (Antigravity Rule `00`)

Dokumen ini adalah cerminan ringkas dan sinkron dari `AGENTS.md` untuk workspace Antigravity. Rujuk ke `AGENTS.md`, `openspec/project.md`, dan `docs/AI_HANDOFF.md` sebelum mengeksekusi tugas.

## 1. Kewajiban Awal & Akhir Sesi
- **Awal Sesi (Wajib Baca):** Baca `AGENTS.md`, `openspec/project.md`, spesifikasi aktif di `openspec/changes/<change-id>/`, dan `docs/AI_HANDOFF.md` sebelum menulis atau memodifikasi kode.
- **Akhir Sesi (Wajib Tulis):** Perbarui **Bagian 3 (AI Changelog)**, **Bagian 4 (Next Steps)**, dan bila ada ambiguitas baru **Bagian 6 (Open Questions)** pada `docs/AI_HANDOFF.md` berdasarkan fakta yang sudah diverifikasi di workspace lokal.

## 2. Hard Constraints (Dilarang Dilanggar)
1. **PRD Read-Only (Immutable):** Dilarang mengubah, menimpa, mengganti nama, atau menghapus `docs/PRD.md`, `docs/PRD-KawalOps.md`, dan `docs/PRD-KawalOps.pdf`.
2. **OpenSpec-Only Execution:** Dilarang menulis kode aplikasi (Rust, React, Flutter, konfigurasi Nginx/systemd, SQL migrations) di luar proposal & `tasks.md` di `openspec/changes/` yang telah disetujui eksplisit oleh Project Owner. Eksekusi wajib mengikuti prinsip **1 change per sesi kerja**.
3. **Owner Override — Native Bare-Metal Linux:** **DILARANG KERAS** menggunakan `Docker`, `Docker Compose`, `Dockerfile`, maupun `Caddy` untuk deployment utama maupun worker. Gunakan **Nginx native**, **systemd** (`kawalops-backend.service`), **PostgreSQL 16 lokal (`127.0.0.1:5432`)**, dan isolasi **`systemd-run` cgroups** (`MemoryMax=1G`, `CPUQuota=200%`, `concurrency = 1`).
4. **Zero Scope Creep & Zero Assumption:** Dilarang menambah fitur, library, atau layanan di luar spesifikasi. Semua detail yang belum spesifik wajib dicatat di `OPEN QUESTIONS` pada `docs/AI_HANDOFF.md`.

## 3. Tech Stack & Plafon Infrastruktur Terkunci
- **Backend Modular Monolith:** **Rust** (`Axum` + `Tokio` + **`SQLx`**, ~50–120 MB RAM, single release binary `cargo build --release` dikelola `kawalops-backend.service` dengan `MemoryMax=256M`) berstruktur **folder standar Laravel** (`backend/src/app/http/{controllers,middleware,requests,resources}`, `backend/src/app/{models,services,jobs}`, `backend/src/{routes,config,bootstrap}`, `backend/database/{migrations,seeders}`).
- **VPS Bootstrap 4 GB RAM (Native Bare-Metal):** Ubuntu 24.04 LTS (4 GB RAM, 4 vCPU, 40 GB NVMe + 4 GB Swap `vm.swappiness=10`, `vm.vfs_cache_pressure=50`), tanpa container runtime, tanpa Kubernetes/ClickHouse/RabbitMQ/Redis/Node SSR. Ephemeral Scanner Worker (Fase 2) memakai `systemd-run` (`concurrency = 1`, `MemoryMax=1G`, `CPUQuota=200%`).
- **Database & Queue:** PostgreSQL 16 lokal native (`127.0.0.1:5432`, `shared_buffers=512MB`, Row-Level Security / RLS per `tenant_id` via role `NOBYPASSRLS`, Table Partitioning `server_metrics`, Job Queue `FOR UPDATE SKIP LOCKED`).
- **Storage:** Cloudflare R2 (private bucket, Direct Presigned URL 5–15 menit, prefix `tenant_id/`, Lifecycle auto-delete 24 jam untuk upload biner sementara).
- **Frontend Web:** **Nginx Native** (TLS 1.3) + React Vite Static SPA (`frontend/dist`) + Tailwind CSS + TanStack Query.
- **Mobile Companion:** Flutter Android-first (Riverpod, Dio, Skeletonizer, FCM, Android Keystore `flutter_secure_storage`, obfuscated `.aab` < 25 MB, B2B Companion App tanpa scanner lokal & tanpa link/checkout web demi kepatuhan Google Play Billing & Dual-Use Policy).
- **Server Agent:** `kawalops-agent` static binary (< 30 MB RAM, outbound-only HTTPS/gRPC mTLS, default `--mode=readonly`, opt-in lokal `--mode=remediate-allowlisted` dengan Allowlisted Playbooks terkompilasi & code-signed, tanpa RCE/upload skrip bebas, hardcoded deny-list file sensitif).
- **Billing:** BeliBayar (`https://app.belibayar.id`, Web Checkout Only, biaya admin dinamis per kanal ditanggung 100% pembeli, kalkulasi *server-side* di Rust mendukung pass-through & gross-up, webhook signature + nominal + idempotency verification).
- **AI Copilot:** External LLM API (*Zero Data Retention*) + Secret Redaction Pipeline (DLP lokal) + validasi skema JSON + PostgreSQL Semantic Cache.

## 4. Guardrail UX (Optimistic vs Pessimistic)
- **Optimistic UI (< 50 ms + auto-rollback):** Hanya untuk triage status non-destruktif, filter/label aset, mute/pin notifikasi, dan preferensi tampilan.
- **Pessimistic Confirmation (wajib konfirmasi server + spinner):** Verifikasi kepemilikan domain/IP, revokasi mTLS Agent, HITL remediation approval (+ MFA), perubahan RBAC/MFA, hapus aset permanen, dan checkout pembayaran.
- **Loading Pattern:** Wajib Skeleton Shimmer (CLS < 0,1), Top Progress Bar, Determinate R2 Upload Progress, dan Multi-Stage Scan Queue Stepper.
