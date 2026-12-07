# Spec Delta

## Purpose

Menyediakan pengelolaan inventaris aset multi-environment, pelacakan siklus hidup tiket kerentanan berbasis skor risiko kontekstual, serta pengiriman peringatan insiden kritis secara asinkron melalui Email dan Slack bagi tim operasional tenant.

## ADDED Requirements

### Requirement: Manajemen Hierarki Aset Berdasarkan Environment
Control Plane SHALL memungkinkan pengguna berwenang (`Owner`, `Admin`, `DevOps`, `Security Analyst` sesuai matriks RBAC) mengelola inventaris aset tenant (server, domain eksternal, API endpoint, aplikasi mobile) yang diklasifikasikan ke dalam environment `Production`, `Staging`, atau `QA`.

#### Scenario: Pendaftaran aset dengan pengelompokan environment dan label
- **WHEN** pengguna `DevOps` mendaftarkan aset server baru pada environment `Production` beserta tag/label operasional
- **THEN** sistem MUST menyimpan aset di bawah `tenant_id` aktif, mencatat peristiwa ke `audit_logs`, dan mengembalikan representasi JSON aset dengan skor postur awal

#### Scenario: Penghapusan aset permanen secara otoritatif
- **WHEN** pengguna `Owner` atau `Admin` mengonfirmasi penghapusan permanen sebuah aset
- **THEN** sistem MUST memvalidasi otorisasi, mencabut kredensial terkait aset dalam transaksi atomik, mencatat ke `audit_logs`, dan mengembalikan konfirmasi akhir untuk alur *Pessimistic Confirmation*

### Requirement: Siklus Hidup Tiket Temuan dan Skor Risiko Kontekstual
Sistem MUST mengelola temuan keamanan dengan tingkat keparahan berbasis CVSS yang disesuaikan konteks eksploitabilitas riil (`Critical`, `High`, `Medium`, `Low`, `Info`) dan mendukung transisi status siklus hidup `Open`, `In Progress`, `Resolved`, `False Positive`, serta `Accepted Risk`.

#### Scenario: Transisi cepat status triage temuan
- **WHEN** pengguna `Security Analyst` atau `DevOps` memperbarui status temuan dari `Open` menjadi `In Progress` atau `Resolved`
- **THEN** endpoint API MUST memvalidasi transisi secara cepat dan idempoten (mendukung *Optimistic UI* < 50 ms di klien dengan pesan error terstruktur bila validasi gagal agar klien dapat melakukan *automatic rollback*)

#### Scenario: Persetujuan ketat untuk status Accepted Risk
- **WHEN** pengguna mengubah status temuan berisiko tinggi/kritis menjadi `Accepted Risk`
- **THEN** sistem MUST mewajibkan alasan tertulis (*justification*), memverifikasi peran yang memiliki wewenang penerimaan risiko (`Owner`/`Admin`/`Security Analyst`), dan menulis jejak permanen ke `audit_logs`

### Requirement: Notifikasi Insiden Real-Time via Email dan Slack
Sistem SHALL mengirimkan notifikasi peringatan otomatis ketika terjadi insiden kritis (seperti server agent terdeteksi offline atau munculnya temuan kerentanan `Critical` baru) ke kanal **Email** dan **Slack** yang dikonfigurasi tenant melalui job asinkron PostgreSQL `SKIP LOCKED`.

#### Scenario: Pengiriman alert temuan Critical ke Slack dan Email
- **WHEN** sebuah temuan baru bertingkat keparahan `Critical` tercatat untuk aset `Production` suatu tenant
- **THEN** sistem MUST memasukkan job notifikasi ke antrean PostgreSQL tanpa memblokir request utama, lalu worker mengirimkan payload peringatan ke kanal Email dan Slack aktif tenant dengan mekanisme *retry* terukur apabila terjadi kegagalan jaringan sementara
