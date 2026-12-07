# Design

## Context

Sesuai PRD v1.9 Bagian 5.2, 6, 7, dan 8.1, `kawalops-agent` merupakan pembeda utama KawalOps yang menyediakan konteks internal server dengan footprint sangat kecil (< 30 MB RAM) sedangkan Backend Rust pada VPS 4 GB RAM harus mampu melayani 50–150 active agents secara serentak tanpa membebani PostgreSQL 16 maupun disk 40 GB NVMe.

## Goals / Non-Goals

**Goals:**
- Membangun crate `agent/` dalam workspace Rust yang sama agar tipe DTO telemetri dan aturan validasi dapat dibagi (*shared contract*) dengan `backend/` serta menghasilkan single static binary bebas dependensi runtime.
- Mengamankan jalur komunikasi *outbound-only* HTTPS/mTLS dengan Private CA internal KawalOps, rotasi sertifikat otomatis, dan revokasi instan.
- Menerapkan *Hardcoded File Deny-List* pada wrapper pembaca berkas tunggal di kode sumber agent sehingga tidak ada modul yang dapat mem-bypass blokir file sensitif.
- Meminimalkan jejak penyimpanan VPS 40 GB NVMe melalui pengiriman SBOM berbasis *diff* dan penyimpanan metrik pada partisi `server_metrics`.

**Non-Goals:**
- Tidak mengimplementasikan mode `--mode=remediate-allowlisted` maupun eksekusi Playbook (`pkg.upgrade`, `ssh.harden`, dll.) pada Fase 1 MVP (dijadwalkan pada Fase 2).
- Tidak membangun kernel driver / eBPF berat yang berisiko melampaui anggaran < 30 MB RAM atau mengganggu stabilitas workload produksi klien.

## Decisions

1. **Rust Static Binary (`musl` untuk Linux x86_64/aarch64):**
   - *Keputusan:* Membangun `kawalops-agent` menggunakan Rust (`tokio` current-thread / lightweight runtime + `rustls` untuk mTLS tanpa ketergantungan OpenSSL sistem host).
   - *Alasan:* Menghasilkan satu biner statis murni (~8–15 MB ukuran biner, < 15–25 MB RSS RAM saat runtime), berbagi ekosistem dengan Backend Rust, dan bebas masalah ketidakcocokan versi `glibc`/OpenSSL antar-distro Linux.
2. **Centralized `SafeFsReader` untuk Hardcoded Deny-List:**
   - *Keputusan:* Melarang pemanggilan `std::fs::read*` langsung di modul CIS/SBOM agent; seluruh pembacaan wajib melalui `SafeFsReader` yang menormalisasi canonical path (termasuk resolusi symlink!) lalu mencocokkannya terhadap daftar pola terlarang (`/etc/shadow`, `/etc/sudoers`, `.ssh`, `*.env`, `*.pem`, `*.key`, direktori DB, kredensial cloud) sebelum membuka file descriptor.
   - *Alasan:* Menutup celah pembacaan tidak sengaja maupun serangan symlink bypass terhadap berkas rahasia klien.
3. **Ingestion Ringan & Pencocokan CVE Asinkron:**
   - *Keputusan:* Endpoint `routes/agent_ingest.rs` memvalidasi identitas `tenant_id` dan `agent_id` langsung dari atribut sertifikat klien mTLS + daftar aktif di memori/DB, menulis batch metrik secara ringkas ke `server_metrics`, dan mendorong pencocokan `CveMatcher` ke job antrean `SKIP LOCKED` hanya ketika hash SBOM berubah atau feed advisory diperbarui.
   - *Alasan:* Menjaga beban CPU dan I/O PostgreSQL untuk 150 agent (2,5–5 request metrik/detik) tetap sangat ringan di VPS 4 GB RAM.
4. **Distribusi Biner & Code-Signing Verification via Cloudflare R2:**
   - *Keputusan:* Artefak rilis `kawalops-agent` beserta signature Ed25519 disimpan di Cloudflare R2 (bukan di disk VPS 40 GB) sehingga skrip installer satu baris mengunduh biner langsung dari R2 dan memverifikasi checksum/tanda tangan kriptografis sebelum aktivasi service systemd/Windows Service.
   - *Alasan:* Menghemat bandwidth dan disk VPS sekaligus memenuhi syarat *supply-chain protection* PRD Bagian 6.

## Risks / Trade-offs

- **[Risiko] Ukuran sinkronisasi feed CVE lokal membebani RAM saat parsing:**
  - *Mitigasi:* Gunakan streaming JSON parser (tanpa memuat seluruh arsip advisory sekaligus ke RAM) pada background job sinkronisasi OSV/NVD, serta simpan hanya indeks paket/ekosistem yang relevan di PostgreSQL.
- **[Risiko] Target OS prioritas pertama untuk rilis biner MVP:**
   - *Mitigasi:* Rilis MVP mendukung Ubuntu, Debian, RHEL/Rocky Linux, dan Amazon Linux pada x86_64 dan aarch64. Trait platform memisahkan telemetri, SBOM, dan audit CIS dari inti agent. Windows Server dijadwalkan pada Fase 2/3.

**Keputusan Owner 8 Desember 2026:** Gunakan HTTPS REST terkompresi (gzip/zstd) via Nginx. Enrollment pertama memakai token sekali pakai melalui TLS 1.3. Rotasi sertifikat dan ingestion mewajibkan mTLS.

Sertifikat klien berlaku 30 hari. Agent memulai rotasi pada sisa masa berlaku paling lama tujuh hari dan menyimpan pasangan sertifikat serta kunci baru secara atomik. Sertifikat lama dicabut saat pasangan baru terkonfirmasi aktif atau paling lambat setelah masa tenggang lima menit. Token enrollment berlaku 15 menit dan hanya dapat dipakai satu kali. Server berstatus `active` menjadi `offline` setelah tiga interval heartbeat berturut-turut terlewat dan transisinya memicu alert server down.
