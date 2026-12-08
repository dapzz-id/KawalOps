# Spec Delta

## Purpose

Menghasilkan laporan kepatuhan PDF terstruktur (Ringkasan Teknis, Eksekutif, UU PDP, ISO 27001, dan OJK/BI) secara hemat memori di Backend Rust, menyimpannya di bucket privat Cloudflare R2 dengan Direct Presigned Download URL, serta menautkan setiap pembuatannya dengan kontrol paket dan audit log.

## ADDED Requirements

### Requirement: Generator Laporan PDF Terstruktur Hemat Memori ke Cloudflare R2
Backend Rust MUST menyediakan layanan asinkron pembuat laporan kepatuhan PDF berbasis pure-Rust (tanpa browser Chromium) yang memetakan temuan CVE, CIS Benchmarks, External Web/Network/API, dan Mobile Static Scan ke klausul regulasi **UU PDP**, **ISO 27001**, dan **OJK/BI**, menyertakan disclaimer positioning terhadap pentest manual/PTaaS, serta mengunggah hasilnya ke bucket privat Cloudflare R2 (`tenant_id/reports/`) tanpa menyimpan file PDF permanen di disk VPS.

#### Scenario: Generasi laporan UU PDP dan ISO 27001 selesai dan diunggah ke R2
- **WHEN** pengguna berizin (`report.generate`) pada paket `Plus` meminta pembuatan laporan kepatuhan berkerangka `uu_pdp` dan `iso_27001`
- **THEN** worker laporan SHALL membangun dokumen PDF di memori berbatas, menyertakan disclaimer eksplisit *automated security testing vs manual PTaaS*, mengunggah PDF ke path `tenant_id/reports/...` di R2, dan memperbarui status laporan menjadi `ready`

### Requirement: Kontrol Akses Paket, Retensi, Presigned Download URL, dan Audit Trail
Sistem MUST mengunci fitur ekspor PDF bagi tenant berstatus `Trial`, membatasi jenis kerangka laporan dan masa retensi (`30`–`365` hari) berdasarkan tier paket aktif di `SubscriptionQuotaGuard`, menerbitkan Download Presigned URL R2 ber-TTL 5–15 menit untuk role berizin `report.read`, serta mencatat setiap event pembuatan dan pengunduhan ke `audit_logs`.

#### Scenario: Tenant Trial ditolak dan pengunduhan berizin tercatat di audit_logs
- **WHEN** tenant `Trial` memanggil `POST /api/v1/reports`
- **THEN** Backend Rust MUST menolak permintaan dengan `403 Forbidden` tanpa mengantrekan job PDF; sedangkan ketika pengguna paket `Standar` ke atas mengunduh laporan siap pakai melalui `GET /api/v1/reports/:id/download`, sistem MUST menerbitkan Presigned URL R2 berjangka pendek dan menyisipkan entri `report.downloaded` ke `audit_logs`
