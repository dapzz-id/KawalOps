# Spec Delta

## Purpose

Menyediakan kapabilitas analisis statis keamanan aplikasi seluler (`.apk` Android dan `.ipa` iOS) berbasis Cloudflare R2 Direct Presigned URL yang hemat memori/disk VPS 4 GB, menegakkan kuota paket berbayar, menyensor hardcoded secrets sebelum disimpan, dan menghapus objek biner secara otomatis pasca-pemindaian.

## ADDED Requirements

### Requirement: Upload Direct-to-R2 dengan Penguncian Trial dan Penegakan Kuota Bulanan
Sistem MUST menerbitkan Direct Presigned URL PUT ke Cloudflare R2 (TTL 5–15 menit, prefix `tenant_id/mobile-scans/`, validasi ukuran & MIME allowlisted) hanya jika tenant memiliki kuota aktif (`max_mobile_scans_per_month` pada `SubscriptionQuotaGuard`), serta menolak mutlak akses fitur ini bagi tenant berstatus `Trial`.

#### Scenario: Tenant Trial ditolak sebelum Presigned URL diterbitkan
- **WHEN** pengguna pada organisasi berstatus `trial` meminta presign upload `.apk` ke `POST /api/v1/mobile-scans/presign-upload`
- **THEN** Backend Rust MUST menolak permintaan (`403` / `402` sesuai kebijakan guard kuota), tidak menghasilkan URL upload Cloudflare R2, dan mencatat penolakan kuota

#### Scenario: Pemakaian kuota bulanan pada paket Lite saat batas tercapai
- **WHEN** tenant paket `Lite` (kuota 1 mobile scan/bulan) mengonfirmasi pengiriman scan ke-1 lalu mengajukan scan ke-2 pada bulan yang sama
- **THEN** scan ke-1 SHALL masuk antrean `queue_name = 'scanner'` dan mengonsumsi kuota bulanan, sedangkan permintaan presign ke-2 MUST ditolak oleh `SubscriptionQuotaGuard`

### Requirement: Validasi Magic Bytes, Anti-Zip-Bomb, dan Eksekusi Serial `systemd-run`
Worker backend MUST menjalankan analisis statis biner di dalam antrean serial `queue_name = 'scanner'` (`concurrency = 1`) berisolasi native Linux `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`), memvalidasi *magic bytes* file arsip ZIP/APK/IPA aktual serta keberadaan `AndroidManifest.xml` atau `Info.plist`, dan menolak arsip dengan indikasi *zip bomb* atau *path traversal*.

#### Scenario: Penolakan berkas ber-MIME palsu atau melebihi batas dekompresi
- **WHEN** klien mengunggah berkas teks/ELF biasa yang diganti ekstensinya menjadi `.apk` atau arsip ZIP dengan entri `../` maupun ukuran dekompresi melebihi ambang aman worker
- **THEN** `MobileStaticAnalyzerService` MUST menggagalkan proses ekstraksi secara aman sebelum memori melebihi batas cgroup `1G`, menandai status scan `failed` tanpa menyimpan data berbahaya ke disk VPS, dan membersihkan direktori kerja sementara

### Requirement: Ekstraksi Statis Keamanan Android/iOS dan Masking DLP Hardcoded Secrets
Analyzer statis MUST memeriksa kerentanan aplikasi mobile mencakup izin berisiko tinggi (`READ_SMS`, `READ_CONTACTS`, lokasi presisi/latar belakang berlebih, dll.), flag `android:debuggable`, `android:allowBackup`, lalu lintas cleartext (`usesCleartextTraffic` / `NSAllowsArbitraryLoads`), endpoint HTTP tidak terenkripsi, serta *hardcoded secrets*, dan menyensor seluruh nilai rahasia melalui `SecretRedactionService` sebelum disimpan ke tabel `findings`.

#### Scenario: Temuan hardcoded API key disensor sebelum masuk database findings
- **WHEN** berkas `.apk` yang dianalisis memuat string hardcoded Google/AWS API key atau token JWT
- **THEN** analyzer MUST menciptakan temuan bertipe severity sesuai pada tabel `findings` dengan bukti berupa string yang telah disensor oleh `SecretRedactionService` (nilai secret utuh tidak pernah disimpan di kolom temuan maupun metadata AI Copilot)

### Requirement: Penghapusan Otomatis Biner R2 Pasca-Analisis dan Pencatatan Audit
Segera setelah analisis statis berstatus `completed` maupun `failed` permanen, worker MUST memanggil `DeleteObject` ke Cloudflare R2 untuk menghapus objek `.apk`/`.ipa`, memperbarui `purged_at` pada `mobile_static_scans`, dan menulis entri ke `audit_logs`.

#### Scenario: Biner `.apk` terhapus dari bucket privat R2 begitu analisis rampung
- **WHEN** worker menyelesaikan pemindaian statis untuk scan `mobile_static_scans` milik Tenant A
- **THEN** sistem SHALL menghapus berkas objek di path `tenant_id/mobile-scans/...` pada R2 via `R2ObjectClient`, mengisi timestamp `purged_at`, dan merekam kejadian `mobile_scan.binary_purged` pada `audit_logs`
