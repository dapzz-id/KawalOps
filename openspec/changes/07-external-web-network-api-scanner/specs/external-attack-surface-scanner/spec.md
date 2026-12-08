# Spec Delta

## Purpose

Menyediakan mekanisme verifikasi kepemilikan aset eksternal, pemindaian Web/Network/TLS/HTTP Security Headers & OpenAPI/Postman DAST non-destruktif yang aman dari SSRF dan terisolasi pada batas resource VPS 4 GB (`concurrency = 1` via `systemd-run`), serta mesin korelasi eksternal-internal.

## ADDED Requirements

### Requirement: Verifikasi Kepemilikan Aset Eksternal Sebelum Pemindaian
Sistem MUST menolak seluruh permintaan pembuatan maupun eksekusi pemindaian eksternal (`domain` atau `api_endpoint`) kecuali kepemilikan target tersebut telah terverifikasi secara kriptografis melalui DNS TXT Record, HTTP File Probe, atau Server Agent aktif pada tenant yang sama.

#### Scenario: Penolakan pemindaian pada domain yang belum terverifikasi
- **WHEN** pengguna memicu pemindaian eksternal pada aset domain `staging.contoh.id` yang masih berstatus `pending_verification`
- **THEN** Backend Rust MUST menolak permintaan dengan status `403 Forbidden`, tidak mengantrekan job pada tabel `jobs`, dan mencatat upaya penolakan ke `audit_logs`

#### Scenario: Verifikasi berhasil melalui DNS TXT atau HTTP probe token
- **WHEN** pemilik atau operator berizin (`asset.verify`) memicu verifikasi kepemilikan dan token acak tenant ditemukan persis pada DNS TXT `_kawalops-verify.contoh.id` atau pada endpoint HTTP `https://contoh.id/.well-known/kawalops-verify.txt`
- **THEN** sistem MUST memperbarui `verification_status` aset menjadi `verified`, mengizinkan aset masuk ke antrean pemindaian eksternal, dan mempertahankan aturan reset otomatis menjadi `pending_verification` bila `identifier` aset diubah

### Requirement: Isolasi Antrean Serial `concurrency = 1` via `systemd-run` dan Batas Timeout
Eksekusi pemindaian eksternal MUST dijalankan melalui antrean PostgreSQL `FOR UPDATE SKIP LOCKED` (`queue_name = 'scanner'`) dengan indeks unik aktif tunggal (`concurrency = 1`), diisolasi menggunakan native Linux `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`), serta dilindungi timeout keras dan pembersihan status bila worker berhenti mendadak.

#### Scenario: Dua permintaan scan serentak diproses serial tanpa memicu OOM
- **WHEN** dua tenant yang berbeda memicu pemindaian Web/API pada saat bersamaan
- **THEN** worker `scanner` SHALL mengklaim dan mengeksekusi maksimal satu job dalam status `running` pada cgroup `systemd-run` (`MemoryMax=1G`, `CPUQuota=200%`), sementara job kedua tetap berstatus `pending` sesuai urutan prioritas tier paket hingga job pertama selesai atau melewati batas timeout

### Requirement: Proteksi Anti-SSRF Mutlak dan Rate Limiting Non-Destruktif
Setiap koneksi jaringan keluar milik verifikator HTTP maupun modul Web/Network/API Scanner MUST melewati `SsrfGuardService` (memblokir IP privat RFC1918, loopback, link-local, metadata cloud `169.254.169.254`, IPv6 internal, DNS rebinding, serta redirect berbahaya) dan menerapkan batas laju permintaan agar tidak mengganggu layanan produksi target.

#### Scenario: Pemblokiran target atau redirect ke alamat metadata cloud dan localhost
- **WHEN** sebuah target domain atau skema OpenAPI mengarah ke hasil resolusi IP `127.0.0.1`, `10.0.0.5`, atau `169.254.169.254` (baik langsung maupun melalui HTTP 302 Redirect)
- **THEN** `SsrfGuardService` MUST membatalkan koneksi sebelum socket terbuka, menandai percobaan target tidak aman tanpa membocorkan respon internal, dan mencatat peristiwa tersebut pada status hasil scan

### Requirement: Modul Network/TLS/HTTP/DNS dan OpenAPI/Postman DAST Beserta Korelasi Agent
Sistem SHALL mengeksekusi pemeriksaan non-destruktif terhadap port layanan terukur, konfigurasi SSL/TLS & kedaluwarsa sertifikat, HTTP security headers, DNS (SPF/DKIM/DMARC), serta pengujian berbasis skema OpenAPI/Postman dari Cloudflare R2 (`CORS`, `JWT`, eksposur sensitif, kontrol akses), lalu mengkorelasikannya melalui `CorrelationEngineService` dengan data SBOM/layanan dari `kawalops-agent`.

#### Scenario: Penyesuaian skor risiko kontekstual berdasarkan korelasi eksternal dan agent
- **WHEN** scanner eksternal mendeteksi layanan TLS/HTTP rentan pada domain terverifikasi dan `kawalops-agent` aktif melaporkan proses paket terkait sedang berjalan pada port terekspos di server tenant yang sama
- **THEN** `CorrelationEngineService` MUST memperbarui atau membuat entri terdeduplikasi di tabel `findings` dengan `contextual_risk_score` yang ditingkatkan (`internet` exposure confirmed) dan menyinkronkan progres scan hingga tahap `completed`

### Requirement: Penegakan Kuota Domain, API, dan Prioritas Antrean per Paket
Backend Rust MUST menegakkan kuota aset eksternal, batas jumlah scan total Trial (`max 2` prioritas terendah), serta pemantauan progres multi-tahap (`pending -> verifying -> scanning -> correlating -> completed`) terisolasi per `tenant_id` di balik PostgreSQL RLS `kawalops_app`.

#### Scenario: Penolakan scan ke-3 pada tenant berstatus Trial
- **WHEN** tenant yang masih berstatus `trial` telah menyelesaikan 2 pemindaian eksternal dan mencoba memicu pemindaian eksternal ke-3
- **THEN** Backend Rust MUST menolak permintaan melalui `SubscriptionQuotaGuard` dengan respons kuota terlampaui tanpa mengantrekan job baru
