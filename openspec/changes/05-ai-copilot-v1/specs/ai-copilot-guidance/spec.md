# Spec Delta

## Purpose

Menghasilkan panduan perbaikan kerentanan yang kontekstual, aman dari kebocoran rahasia maupun serangan *prompt injection*, serta efisien secara biaya melalui kombinasi penyensoran DLP lokal, External LLM API *Zero Data Retention*, dan caching terpusat di PostgreSQL.

## ADDED Requirements

### Requirement: Pipeline Penyensoran Rahasia Deterministik Sebelum Inferensi LLM
Seluruh metadata temuan kerentanan dan konteks konfigurasi MUST melewati `SecretRedaction` pipeline lokal di Backend Rust sebelum dikirim ke External LLM API untuk menyamarkan API key, token JWT/Bearer, password, private key, string koneksi database, serta pengenal data pribadi (PII) sesuai mandat UU PDP.

#### Scenario: Penyensoran kredensial dan PII pada konteks temuan
- **WHEN** sebuah metadata temuan miskonfigurasi secara tidak sengaja memuat potongan token Bearer, nilai password pada URI database, atau alamat email internal
- **THEN** `SecretRedaction` MUST mengganti seluruh pola sensitif tersebut dengan placeholder redaksi deterministik (seperti `[REDACTED_SECRET]` atau `[REDACTED_PII]`) sebelum payload meninggalkan Backend Rust, dan memastikan rahasia asli tidak pernah tercatat di log maupun terkirim ke provider LLM

### Requirement: Integrasi External LLM Zero-Retention dan Validasi Skema JSON Ketat
Layanan AI Security Copilot MUST memanggil External Managed LLM API yang dikonfigurasi *Zero Data Retention* (0 MB beban model di VPS 4 GB) dan memvalidasi responsnya terhadap skema JSON terstruktur yang kaku sebelum menyajikannya kepada pengguna.

#### Scenario: Pembuatan panduan perbaikan dalam Bahasa Indonesia atau Inggris
- **WHEN** pengguna berwenang meminta penjelasan dan rekomendasi perbaikan AI Copilot atas suatu temuan CVE atau aturan CIS Benchmarks
- **THEN** sistem SHALL mengembalikan respons JSON tervalidasi yang berisi ringkasan risiko dalam bahasa pilihan (Indonesia/Inggris), analisis dampak, langkah perbaikan berurutan, dan snippet patch/konfigurasi siap salin tanpa menyertakan aksi eksekusi otomatis

#### Scenario: Penolakan output LLM yang gagal validasi skema atau terindikasi injeksi
- **WHEN** respons dari External LLM API tidak sesuai dengan skema JSON terstruktur atau memuat struktur di luar field yang diizinkan akibat upaya *prompt injection* pada metadata paket/banner
- **THEN** `CopilotService` MUST membuang output tersebut, tidak menyimpannya ke cache, dan mengembalikan respons fallback aman tanpa mengeksekusi atau merender instruksi berbahaya

### Requirement: PostgreSQL Semantic Cache Bebas Konteks Rahasia Tenant
Sistem SHALL menyimpan hasil panduan remediasi yang telah lolos validasi untuk kerentanan kanonis (kombinasi ID CVE atau ID aturan CIS, keluarga OS, nama paket/layanan, versi, dan bahasa panduan) di dalam PostgreSQL Semantic Cache agar permintaan serupa dapat dilayani cepat tanpa biaya token LLM tambahan.

#### Scenario: Pemanfaatan cache lintas permintaan untuk CVE umum tanpa kebocoran data tenant
- **WHEN** pengguna meminta panduan perbaikan untuk CVE populer (misalnya pada paket `openssl` atau `nginx` di Ubuntu 24.04) yang kunci kanonisnya sudah tersedia dan masih valid di `copilot_semantic_cache`
- **THEN** sistem MUST mengembalikan panduan dari cache PostgreSQL yang dijamin bersih dari nama host, alamat IP, maupun identitas tenant mana pun tanpa melakukan panggilan jaringan baru ke External LLM API

### Requirement: Penegakan Kuota Query Bulanan AI Copilot per Paket
Sistem MUST memeriksa dan mencatat pemakaian kuota query AI Security Copilot per siklus tagihan bulanan tenant sesuai tier paket aktif (`Lite`: 20, `Standar`: 75, `Plus`: 250, `Pro`: 800, `Ultra`: 2.000 query/bulan).

#### Scenario: Penolakan permintaan saat kuota bulanan AI Copilot habis
- **WHEN** sebuah tenant pada paket `Lite` telah menghabiskan 20 query AI Copilot dalam bulan berjalan dan mengajukan permintaan ke-21
- **THEN** Backend Rust MUST menolak permintaan dengan kode status batas kuota terstruktur tanpa memanggil External LLM API
