# Tasks

## 1. Skema Database Ingestion Agent, mTLS, SBOM, & CVE

- [ ] 1.1 Buat migrasi tabel `server_agents`, `agent_enrollment_tokens`, `agent_certificates` (status aktif/revoked), `sbom_snapshots` (hash & daftar paket terkompresi/terstruktur), dan `cve_advisories` beserta kebijakan PostgreSQL RLS
- [ ] 1.2 Implementasikan `AgentMtlsService` di `backend/src/app/services/` untuk penerbitan token pendaftaran, penandatanganan sertifikat klien mTLS, rotasi sertifikat, revokasi otoritatif (*Pessimistic Confirmation*), serta validasi kuota active agent per paket tenant

## 2. Biner `kawalops-agent` (Read-Only, mTLS, & Hardcoded Deny-List)

- [ ] 2.1 Inisialisasi crate `agent/` (`kawalops-agent`) dengan runtime hemat memori (< 30 MB RAM), argumen CLI terkunci `--mode=readonly`, dan klien `rustls` mTLS *outbound-only*
- [ ] 2.2 Implementasikan `SafeFsReader` dengan resolusi canonical path/symlink dan *hardcoded deny-list* permanen (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `~/.ssh/*`, `*.env`, `*.pem`, `*.key`, direktori DB PostgreSQL/MySQL, `~/.aws/*`, `~/.gcp/*`) beserta unit test yang menguji upaya bypass symlink
- [ ] 2.3 Implementasikan kolektor metrik kesehatan host (CPU, RAM, Disk I/O, layanan inti) dengan pengiriman interval 30–60 detik dan kolektor SBOM berbasis perubahan (*diff* `dpkg`/`rpm` & runtime)
- [ ] 2.4 Implementasikan evaluator baca-saja CIS Benchmarks dasar (konfigurasi SSH, permission metadata file kritis, kebijakan PAM/password, status firewall lokal) serta templat skrip instalasi satu baris terverifikasi tanda tangan Ed25519 dari Cloudflare R2

## 3. Ingestion Gateway, CVE Matcher, & Pemantau Heartbeat di Backend Rust

- [ ] 3.1 Implementasikan endpoint ingestion mTLS pada `backend/src/routes/agent_ingest.rs` dan `agent_controller.rs` untuk menerima heartbeat metrik (ke partisi `server_metrics`), diff SBOM, dan hasil audit CIS Benchmarks
- [ ] 3.2 Implementasikan job sinkronisasi streaming advisory CVE (OSV/NVD) dan service `CveMatcher` dengan fingerprint deduplikasi temuan, auto-resolve saat paket ter-patch, serta penyesuaian skor risiko berdasarkan konteks proses aktif
- [ ] 3.3 Implementasikan job pemantau heartbeat periodik untuk menandai agent `Offline` dan memicu job notifikasi kritis

## 4. Verifikasi Footprint, Keamanan, & Dokumentasi Handoff

- [ ] 4.1 Jalankan `cargo test` pada `agent/` dan `backend/` untuk memverifikasi: penolakan pembacaan seluruh pola *hardcoded deny-list*, penolakan koneksi dari sertifikat mTLS yang telah di-revoke, deduplikasi temuan CVE, serta profil konsumsi RAM binary `kawalops-agent` (< 30 MB)
- [ ] 4.2 Perbarui Bagian 3 (AI Changelog) dan Bagian 4 (Next Steps) pada `docs/AI_HANDOFF.md`
