# Spec Delta

## Purpose

Menjamin seluruh layanan inti KawalOps berjalan stabil, aman, dan bebas *Out-of-Memory* (OOM) maupun kepenuhan disk di atas satu VPS Bootstrap (4 GB RAM, 4 vCPU, 40 GB NVMe) menggunakan deployment Native Bare-Metal Linux (Nginx, systemd, PostgreSQL 16 lokal) dan offloading penyimpanan objek ke Cloudflare R2.

## ADDED Requirements

### Requirement: Plafon Memori dan Deployment Native Bare-Metal Linux VPS 4 GB
Infrastruktur Bootstrap MUST menjalankan seluruh layanan inti langsung secara native di OS Linux menggunakan `systemd`, `Nginx`, dan `PostgreSQL 16` lokal tanpa container engine, tanpa Kubernetes, tanpa ClickHouse, tanpa message broker eksternal (RabbitMQ/Redis/NATS), dan tanpa server Node.js SSR, sehingga total konsumsi memori saat idle berada di kisaran ~1,1–1,4 GB RAM dan saat beban puncak 1 scan aktif tidak melebihi ~2,1–2,5 GB RAM.

#### Scenario: Pengelolaan Backend Rust dengan systemd dan tuning PostgreSQL 16 lokal
- **WHEN** layanan Backend Rust dan PostgreSQL 16 dikonfigurasi pada host VPS 4 GB
- **THEN** unit `kawalops-backend.service` MUST berjalan sebagai user non-root dengan `Restart=always`, membaca variabel environment, serta dibatasi `MemoryMax=256M`, sementara konfigurasi PostgreSQL 16 lokal (`127.0.0.1:5432`) menyetel `shared_buffers = 512MB` dan `row_security = on`

#### Scenario: Pembatasan keras Ephemeral Scanner Worker berbasis Linux cgroups
- **WHEN** sebuah tugas pemindaian eksternal/aplikasi dieksekusi pada host VPS 4 GB
- **THEN** sistem MUST membatasi maksimal `concurrency = 1` pekerjaan aktif dengan isolasi native Linux `systemd-run` (`MemoryMax=1G` dan `CPUQuota=200%`) tanpa menggunakan container runtime

### Requirement: Reverse Proxy Nginx Native TLS 1.3 dan Static SPA Serving
Sistem SHALL menggunakan **Nginx** native (~30–50 MB RAM) sebagai pintu masuk tunggal HTTP/HTTPS yang menegakkan enkripsi TLS 1.3 untuk menyajikan berkas static build Web SPA (`frontend/dist`) dan meneruskan rute `/api/`, `/agent/`, serta `/webhooks/` ke Backend Rust pada `127.0.0.1:8080`.

#### Scenario: Penerusan trafik API dan webhook melalui Nginx TLS 1.3
- **WHEN** klien mengirimkan request HTTPS ke endpoint `/api/v1/health` atau `/webhooks/*`
- **THEN** Nginx MUST melayani koneksi dengan TLS 1.3 dan meneruskan request ke proses lokal Backend Rust (`127.0.0.1:8080`) tanpa menjalankan server rendering Node.js

### Requirement: Offloading Penyimpanan Objek Privat Cloudflare R2
Sistem MUST mengalihkan seluruh penyimpanan berkas biner upload pengguna, laporan PDF, artefak distribusi biner agent, dan arsip backup database ke bucket Cloudflare R2 yang bersifat *strictly private* menggunakan S3-compatible Direct Presigned URL, tanpa menyimpan berkas upload tersebut di disk lokal 40 GB NVMe VPS.

#### Scenario: Pembuatan Direct Presigned URL terisolasi per tenant
- **WHEN** layanan internal meminta URL unggah atau unduh objek untuk suatu tenant
- **THEN** layanan `R2Presign` MUST menghasilkan Presigned URL dengan masa berlaku singkat antara 5 hingga 15 menit, membatasi ukuran serta tipe konten berkas, dan memaksa key objek berada di bawah prefix terisolasi `tenant_id/`
