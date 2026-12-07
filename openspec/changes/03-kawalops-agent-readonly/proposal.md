# Proposal

## Why

Untuk memangkas *alert fatigue* dan *false positive* tanpa membuka port inbound pada firewall server pelanggan, KawalOps membutuhkan agen telemetri internal ringan (`kawalops-agent`) yang beroperasi ketat dalam mode *Read-Only* di Fase 1 MVP guna mengirimkan metrik kesehatan host, inventaris paket (SBOM) berbasis perubahan, pencocokan CVE otomatis, serta audit konfigurasi dasar CIS Benchmarks.

## What Changes

- Membangun single static binary `kawalops-agent` (target footprint RAM < 30 MB, CPU rata-rata < 2%, skrip instalasi satu baris < 2 menit) yang secara bawaan terkunci pada `--mode=readonly` tanpa kapabilitas remote shell (RCE) atau upload skrip bebas.
- Mengimplementasikan jalur registrasi agent berbasis token sekali pakai (*enrollment token*) yang menerbitkan sertifikat **Mutual TLS (mTLS)** untuk komunikasi *outbound-only* ke Ingestion Gateway Backend Rust (`routes/agent_ingest.rs`), lengkap dengan rotasi sertifikat otomatis dan fitur revokasi otoritatif.
- Menanamkan **Hardcoded File Deny-List** langsung di dalam biner agent untuk memblokir pembacaan berkas sensitif (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `~/.ssh/*`, `*.env`, `*.pem`, `*.key`, direktori data PostgreSQL/MySQL, kredensial cloud `~/.aws/*` & `~/.gcp/*`, kode sumber aplikasi, serta data PII).
- Mengimplementasikan pengumpulan metrik kesehatan host (CPU, RAM, Disk I/O, status layanan inti) pada interval 30–60 detik ke tabel partisi `server_metrics` serta deteksi heartbeat server offline untuk 50–150 active agents di VPS 4 GB.
- Mengimplementasikan ekstraksi **SBOM / inventaris paket** berbasis selisih perubahan (*diff*) dari package manager OS dan runtime bahasa, dipadukan dengan service `CveMatcher` (pencocokan database OSV/NVD/vendor advisories + deduplikasi temuan).
- Mengimplementasikan modul audit konfigurasi dasar **CIS Benchmarks** dalam mode baca-saja (kebijakan SSH, izin file sistem kritis, PAM/password policy, dan status firewall lokal).

## Capabilities

### New Capabilities
- `server-agent-telemetry`: Biner statis `kawalops-agent` mode *read-only* (< 30 MB RAM), pendaftaran & komunikasi *outbound-only* mTLS, *hardcoded file deny-list*, serta ingestion telemetri kesehatan host dan deteksi server offline.
- `sbom-cve-cis-auditing`: Pengumpulan SBOM berbasis *diff*, pencocokan kerentanan CVE terdeduplikasi di Backend Rust, serta evaluasi konfigurasi keamanan dasar CIS Benchmarks.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):** Crate/direktori baru `agent/` (`kawalops-agent`), `backend/src/routes/agent_ingest.rs`, `backend/src/app/http/controllers/agent_controller.rs`, `backend/src/app/services/{agent_mtls_service.rs, cve_matcher_service.rs}`, `backend/src/app/jobs/` (offline heartbeat monitor & sinkronisasi feed CVE), serta migrasi tabel `server_agents`, `agent_certificates`, `sbom_snapshots`, dan `cve_advisories`.
- **Ketergantungan:** Membutuhkan `01-bootstrap-infra-and-rust-skeleton` (partisi `server_metrics`, R2 Presigned URL distribusi biner) dan `02-control-plane-auth-rbac` (entitas aset, temuan, RLS, dan alert Email/Slack).
- **Di luar cakupan (Fase 2/3):** Eksekusi perbaikan `--mode=remediate-allowlisted` (Allowlisted Playbooks 1-Click Remediation baru diimplementasikan di Fase 2) dan Real-Time File Integrity Monitoring (FIM) / deteksi anomali proses tingkat lanjut (Fase 3).
