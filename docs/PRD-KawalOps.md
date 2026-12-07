# Product Requirements Document (PRD): KawalOps — Platform SaaS Continuous Security, Vulnerability Assessment & Server Monitoring

## 1. Informasi Dokumen

| Parameter | Rincian Dokumen |
| :--- | :--- |
| **Nama Proyek / Produk** | KawalOps — Platform SaaS Continuous Threat Exposure Management (CTEM) & Server Monitoring |
| **Versi Dokumen** | 1.9 (Perubahan Backend Modular Monolith ke Rust dengan Struktur Standar Laravel) |
| **Platform Klien & Distribusi** | Web Dashboard (React Vite SPA) + Mobile Companion App (Flutter — rilis awal Android via Google Play Store menggunakan akun Developer aktif; siap build iOS di fase ekspansi). |
| **Tanggal** | 6 Desember 2026 |
| **Status** | Draft untuk Review Bisnis & Teknis |
| **Pemilik Produk** | Business Owner / Product Lead |
| **Payment Gateway & Billing** | [BeliBayar](https://app.belibayar.id) (Web Dashboard Checkout Only; biaya admin dinamis sesuai kanal pembayaran yang tersedia di BeliBayar dan ditanggung pembeli secara transparan). |
| **Target Pasar Utama** | UKM, Mid-Market, dan Enterprise (Fokus awal: Indonesia & Asia Tenggara) |
| **Target Infrastruktur Awal** | Single VPS (4 GB RAM, 4 vCPU, 40 GB NVMe + 4 GB Swap) + Cloudflare R2 (Object Storage) dengan arsitektur siap scale-up. |

---

## 2. Ringkasan Eksekutif & Visi Produk

### 2.1 Latar Belakang Masalah
Banyak organisasi menghadapi tiga hambatan utama dalam operasional keamanan siber:
* **Fragmentasi alat:** Pemindaian kerentanan eksternal (web dan jaringan), pengujian keamanan aplikasi mobile, serta pemantauan server internal dijalankan pada platform terpisah, memicu isolasi data operasional.
* **Kelelahan notifikasi (Alert Fatigue):** Alat pemindai tradisional memunculkan ribuan temuan CVE mentah tanpa memperhitungkan apakah celah tersebut benar-benar aktif atau dapat dieksploitasi, sehingga menyulitkan tim IT dan DevOps menentukan skala prioritas.
* **Hambatan biaya & kepatuhan lokal:** Solusi enterprise global mematok biaya lisensi tinggi dalam denominasi USD, membutuhkan proses implementasi rumit, serta belum menyediakan laporan siap audit yang disesuaikan dengan regulasi lokal seperti UU PDP, standar OJK/BI, dan ISO 27001.

### 2.2 Visi & Proposisi Nilai Utama
KawalOps hadir sebagai platform SaaS keamanan terpadu berbasis *Continuous Threat Exposure Management (CTEM)* yang mengintegrasikan *External Vulnerability Assessment* (Jaringan, Web, API, Mobile) dengan *Server Security Agent* berbasis telemetri internal. Dengan mengkorelasikan data visibilitas luar dan dalam server secara otomatis, platform mampu memangkas volume *false positive*, mempercepat proses perbaikan celah (*remediation*) bagi pengembang, serta menghadirkan pelaporan kepatuhan regulasi siap pakai dengan skema harga yang terjangkau.

### 2.3 Posisi Produk terhadap Penetration Testing
Platform ini secara tegas diposisikan sebagai solusi *Continuous Automated Security & Vulnerability Testing*, bukan sebagai substitusi total terhadap *penetration testing* manual yang menguji kerentanan logika bisnis secara mendalam. Untuk kebutuhan sertifikasi atau pelaporan formal kepada pihak regulator, ekosistem bisnis KawalOps dirancang agar mendukung modul add-on **PTaaS (Penetration Testing as a Service)** yang melibatkan pentester profesional.

---

## 3. Target Pengguna & Persona

| Persona | Peran & Tanggung Jawab | Masalah Utama (Pain Points) | Kebutuhan Utama di Platform |
| :--- | :--- | :--- | :--- |
| **CTO / VP of Engineering** | Mengelola risiko teknologi, alokasi anggaran infrastruktur, dan kepatuhan audit. | Sulit memantau postur keamanan lintas sistem secara holistik; biaya lisensi solusi global membebani anggaran. | Dashboard eksekutif real-time, kuantifikasi skor risiko yang lugas, dan laporan kepatuhan regulasi siap kirim. |
| **DevOps / SRE / SysAdmin** | Menjaga stabilitas infrastruktur server, otomasi deployment, dan ketersediaan layanan. | Agent pemantau konvensional membebani resource; daftar CVE minim panduan teknis yang aplikatif. | Instalasi agent satu baris di bawah 2 menit, footprint sumber daya rendah, dan instruksi patch/konfigurasi praktis. |
| **Security Engineer / Compliance Officer** | Memastikan integritas keamanan aplikasi dan kepatuhan terhadap regulasi industri. | Menghabiskan waktu memilah ratusan false positive; kesulitan memetakan temuan ke framework kepatuhan. | Korelasi temuan otomatis antara sisi eksternal dan internal, audit CIS Benchmarks, serta pemetaan audit UU PDP / OJK / ISO 27001. |

---

## 4. Diferensiasi & Keunggulan Kompetitif

* **Korelasi Data Eksternal + Internal:** Mesin analitik memvalidasi silang temuan scanner eksternal (seperti port publik terbuka atau deteksi banner layanan) dengan data proses sistem dan daftar paket aktif dari KawalOps Agent guna mengeliminasi temuan *false positive*.
* **UX Ramah Developer, Responsif & Actionable Remediation:** KawalOps Agent dapat dipasang melalui satu baris perintah dalam waktu kurang dari 2 menit. Antarmuka Web dan Mobile dirancang modern dan terasa instan melalui Optimistic UI, Skeleton Shimmer, serta pelacakan progres scan/upload secara real-time, dengan setiap temuan disertai rekomendasi perbaikan teknis langsung (konfigurasi Nginx/Apache, instruksi patch OS, atau perbaikan security headers).
* **Kepatuhan Regulasi Lokal & Skema Biaya Transparan:** Menyediakan laporan bawaan yang siap diaudit untuk standar UU PDP, regulasi OJK/BI, dan ISO 27001, disertai skema langganan bulanan yang kompetitif untuk pasar mid-market kawasan Asia Tenggara.
* **Arsitektur Hybrid SaaS + PTaaS:** Platform dirancang terpadu untuk mengakomodasi kebutuhan validasi manual oleh penetration tester profesional sebagai layanan add-on verifikasi regulasi tingkat lanjut.

---

## 5. Persyaratan Fungsional (Functional Requirements)

### 5.1 Modul A: Control Plane & Multi-Tenant Dashboard
* **Autentikasi & Manajemen Akses:** Mewajibkan penggunaan Multi-Factor Authentication (MFA), integrasi SSO/SAML untuk tier Enterprise, dan granular Role-Based Access Control (Owner, Admin, Security Analyst, DevOps, Read-Only Auditor).
* **Manajemen Aset & Organisasi:** Menerapkan isolasi data multi-tenant secara ketat dan pengelompokan hierarki aset (server, domain eksternal, API endpoints, aplikasi mobile) berdasarkan environment (Production, Staging, QA).
* **Manajemen Temuan & Prioritas Risiko:** Pengelompokan tingkat keparahan berbasis skor CVSS yang disesuaikan dengan konteks eksploitabilitas riil di server, dilengkapi tracking status siklus hidup tiket (Open, In Progress, Resolved, False Positive, Accepted Risk).
* **Notifikasi & Integrasi:** Pengiriman peringatan real-time untuk insiden kritis melalui Email, Slack, Microsoft Teams, Webhook, serta integrasi issue tracking dua arah ke Jira dan GitHub Issues.
* **Pelaporan & Kepatuhan:** Fitur generate laporan PDF tingkat eksekutif maupun rincian teknis, dilengkapi pemetaan otomatis terhadap klausul ISO 27001, UU PDP, dan standar regulasi sektor finansial.
* **Billing & Payment Gateway (BeliBayar):** Integrasi pembayaran langganan bulanan dan tahunan melalui [BeliBayar](https://app.belibayar.id) khusus di Web Dashboard (bukan di dalam aplikasi Android agar patuh kebijakan Google Play Billing). Daftar kanal pembayaran dan struktur biaya admin ditarik secara dinamis sesuai kanal aktif di BeliBayar (mendukung skema tarif persentase, nominal tetap/flat, maupun kombinasi keduanya). Seluruh biaya admin ditanggung pembeli dan ditampilkan secara transparan pada layar checkout dan invoice secara real-time saat pembeli memilih metode pembayaran (`Subtotal Harga Paket + Biaya Admin Kanal Pembayaran = Total Bayar`), mendukung mode fee pass-through bawaan maupun rumus gross-up agar merchant menerima 100% nominal harga paket bersih, serta dilengkapi aktivasi paket otomatis melalui webhook.

### 5.2 Modul B: KawalOps Server Security Agent (Internal Telemetry & Auditing)
* **Profil Agent:** Static binary tunggal lintas arsitektur sistem operasi (Linux: Ubuntu, Debian, RHEL/Rocky Linux, Amazon Linux; serta Windows Server) tanpa ketergantungan runtime eksternal (`kawalops-agent`).
* **Komunikasi Outbound-Only:** Agent secara eksklusif menginisiasi koneksi keluar ke SaaS Gateway melalui protokol aman HTTPS/gRPC, meniadakan kebutuhan membuka port inbound pada firewall klien.
* **Inventaris Paket & Pencocokan CVE:** Pengumpulan Software Bill of Materials (SBOM) berkala dari package manager OS dan runtime bahasa, dicocokkan otomatis dengan basis data CVE terpadu (NVD, OSV, security advisories vendor).
* **Audit Konfigurasi (CIS Benchmarks):** Evaluasi kesesuaian konfigurasi keamanan sistem operasi (kebijakan pengerasan SSH, perizinan file sistem kritis, konfigurasi PAM/password, status firewall lokal).
* **File Integrity Monitoring (FIM) & Monitoring Kesehatan:** Pemantauan perubahan integritas file dan direktori sistem sensitif, dipadukan dengan metrik telemetri kinerja host (utilisasi CPU, RAM, disk I/O, status layanan inti, dan deteksi anomali proses).
* **Mode Operasi Dua Tingkat (Default Read-Only + Opt-In Safe Remediation) & Auto-Update Aman:** Secara bawaan saat instalasi, Agent berjalan ketat dalam mode Read-Only (`--mode=readonly`). Klien yang menginginkan fitur perbaikan langsung dapat mengaktifkan mode Opt-In Safe Remediation secara lokal di server (`--mode=remediate-allowlisted`) — tidak dapat diaktifkan secara sepihak dari cloud. Dalam mode ini, Agent hanya mengeksekusi katalog aksi perbaikan aman (Allowlisted Playbooks) yang sudah dikompilasi dan ditandatangani secara kriptografis di dalam biner, tanpa pernah menerima upload skrip bebas atau eksekusi remote shell (RCE). Pembaruan biner wajib menggunakan *cryptographic code-signing*.

### 5.3 Modul C: External Network & Attack Surface Assessment
* **Pemindaian Agentless Terjadwal & On-Demand:** Eksekusi pemindaian dari cloud worker container yang terisolasi secara dinamis untuk setiap tenant.
* **Cakupan Deteksi:** Pemetaan port terbuka dan identifikasi service banner, analisis konfigurasi protokol SSL/TLS beserta masa aktif sertifikat, verifikasi HTTP security headers, validasi konfigurasi record DNS (SPF, DKIM, DMARC), serta penemuan subdomain terekspos.
* **Rate Limiting & Kontrol Beban:** Pengaturan kecepatan transmisi probe scanning adaptif untuk mencegah timbulnya gangguan performa atau downtime pada infrastruktur produksi milik target.

### 5.4 Modul D: Continuous Application Security Testing (Web, API & Mobile)

#### Web & API DAST (Dynamic Application Security Testing)
* **Modern SPA Crawling:** Mesin perayap berbasis headless browser untuk menganalisis aplikasi web berbasis SPA (React, Vue, Angular).
* **Pengujian Berbasis Skema API:** Kemampuan eksekusi pemindaian berbasis import OpenAPI/Swagger specification atau Postman Collection.
* **Authenticated Scanning:** Pengujian keamanan pada area terproteksi menggunakan manajemen state autentikasi (cookie, session token, Bearer header).
* **Cakupan Kerentanan OWASP Top 10:** Deteksi injeksi perintah (SQLi), Cross-Site Scripting (XSS), Server-Side Request Forgery (SSRF), miskonfigurasi CORS/JWT, Broken Access Control, dan eksposur informasi sensitif.

#### Mobile Application Security Testing (MAST)
* **Analisis Statis (Prioritas Tahap Awal):** Fitur upload biner aplikasi (`.apk` untuk Android dan `.ipa` untuk iOS) melalui web dashboard atau pipeline CI/CD guna mendeteksi hardcoded API keys/credentials, penyimpanan lokal tidak aman, algoritma enkripsi usang, alokasi permission berlebih, status debug flag aktif, serta ekstraksi endpoint API untuk pengujian DAST lanjutan.
* **Analisis Dinamis (Tahap Lanjutan / Enterprise):** Eksekusi biner terisolasi di cloud sandbox/emulator untuk memonitor lalu lintas jaringan runtime, mendeteksi bypass SSL pinning, dan memvalidasi mekanisme perlindungan integritas aplikasi.

### 5.5 Modul E: Correlation & Deduplication Engine
* **Deduplikasi Temuan:** Normalisasi data lintas jadwal pemindaian untuk mencegah timbulnya tiket pelaporan ganda atas kerentanan yang sama.
* **Korelasi Kontekstual Eksternal-Internal:** Memadukan visibilitas eksternal (port/layanan terekspos ke internet publik) dengan telemetri internal agent (proses layanan dan versi package aktif) guna menentukan skor risiko aktual, menaikkan prioritas celah yang aktif terekspos, dan menurunkan prioritas paket rentan yang tidak dieksekusi.

### 5.6 Modul F: Mobile Companion App (Flutter — Android First)
* **Cakupan & Peran Aplikasi (Companion Mode):** Bertindak sebagai pendamping operasional (on-call & executive monitoring) yang terhubung ke REST API Backend Rust yang sama dengan Web Dashboard. Tidak menjalankan modul pemindaian/scanner secara lokal di perangkat ponsel.
* **Real-Time Push Notification (Firebase Cloud Messaging):** Peringatan instan berprioritas tinggi saat server offline, lonjakan anomali CPU/RAM/Disk, temuan CVE Critical baru, atau perubahan File Integrity Monitoring (FIM), dengan dukungan pengelompokan notifikasi per tingkat keparahan.
* **Executive & Server Health Dashboard:** Tampilan ringkas postur keamanan global, daftar server aktif/offline beserta metrik kesehatan (CPU, RAM, Disk), dan ringkasan temuan kerentanan terbaru.
* **Triage & Aksi Cepat Insiden:** Kemampuan melihat detail temuan kerentanan dan rekomendasi perbaikan, mengubah status tiket (Open, In Progress, Resolved, False Positive, Accepted Risk), memicu on-demand scan untuk aset yang sudah terverifikasi, serta melihat/mengunduh laporan PDF melalui Presigned URL Cloudflare R2.
* **Keamanan & Autentikasi Mobile:** Login terintegrasi dengan MFA, kunci biometrik lokal (sidik jari/Face Unlock), penyimpanan token sesi terenkripsi pada Android Keystore (`flutter_secure_storage`), serta dukungan mode gelap/terang ramah operasional.
* **Strategi Distribusi Play Store:** Build dalam format Android App Bundle (`.aab`) untuk distribusi melalui akun Google Play Store Developer yang sudah dimiliki; arsitektur Flutter single codebase disiapkan agar dapat dikompilasi ke iOS (Apple App Store) tanpa menulis ulang aplikasi saat tahap scale-up.

### 5.7 Standar Pengalaman Pengguna (UX) & Perceived Performance (Web React & Mobile Flutter)
* **Optimistic UI (dengan Guardrail Keamanan):** Diterapkan pada aksi operasional berisiko rendah dan berfrekuensi tinggi agar respon terasa instan (< 50 ms), seperti perubahan status triage temuan (Open, In Progress, Resolved, False Positive), penyematan/mute notifikasi, perubahan filter/label aset, dan pengaturan preferensi tampilan. Dilengkapi mekanisme *automatic rollback* disertai pesan error/tombol Retry apabila respons server gagal.
  * **Pengecualian Kritis (Pessimistic Confirmation):** Aksi yang berdampak langsung pada keamanan dan legalitas—seperti verifikasi kepemilikan domain/IP, pencabutan sertifikat/token Server Agent, perubahan hak akses RBAC/MFA, dan penghapusan aset permanen—wajib menunggu konfirmasi otoritatif dari Backend Rust dengan indikator *button loading spinner* (tidak menggunakan Optimistic UI).
* **Skeleton Shimmer Loading:** Menggantikan *full-page blocking spinner* pada seluruh layar pemuatan data awal (kartu KPI dashboard, daftar server, tabel temuan CVE, detail aset, dan daftar notifikasi) di Web React (Tailwind shimmer/skeleton) maupun Mobile Flutter (`skeletonizer`/`shimmer`) guna menjaga kestabilan tata letak (Zero Layout Shift).
* **Progress Bar Real-Time & Status Antrean:** Menggunakan *determinate progress bar* (0–100%, ukuran terunggah, dan tombol batal) saat klien mengunggah biner `.apk`/`.ipa` atau skema OpenAPI/Postman langsung ke Presigned URL R2; *multi-stage stepper* dan progress bar transparan (`Menunggu Antrean -> Mengunduh Aset -> Pemindaian Berjalan -> Korelasi Data -> Selesai`) beserta indikator antrean VPS `Concurrency = 1` agar pengguna memahami progres serial; serta indikator progres asinkron saat pembuatan laporan PDF hingga siap diunduh dari R2.
* **Pola UX Pelengkap (Caching, Feedback & Ketahanan Koneksi):** Caching klien dengan pola Stale-While-Revalidate (SWR) via TanStack Query (React) dan Riverpod/local cache (Flutter); umpan balik non-blocking toast/snackbar dengan aksi Undo sementara dan tombol Retry; Actionable Empty States informatif serta Error Boundaries modular; dan interaksi native mobile pada Flutter mencakup Pull-to-Refresh, Haptic Feedback halus, Offline/Reconnecting Banner, serta Optimistic Badge Clearing.

### 5.8 Modul G: AI Security Copilot & Safe Automated Remediation
* **AI Security Copilot (Panduan Perbaikan Kontekstual):** Menganalisis temuan kerentanan dari Server Agent, Network, Web/API DAST, dan Mobile Static Analysis untuk menghasilkan penjelasan risiko dalam bahasa Indonesia/Inggris yang mudah dipahami, skala prioritas perbaikan, serta potongan konfigurasi/kode perbaikan spesifik (mis. parameterized query SQL, perbaikan header CORS/JWT, hardening Nginx/Docker) — murni bersifat membantu penanganan celah.
* **Safe 1-Click Agent Remediation (Allowlisted Playbooks Only):** Untuk celah di server yang terpasang Agent (mode opt-in aktif), AI memetakan temuan ke ID Playbook aman yang telah dikompilasi di biner Agent, mencakup:
  * `pkg.upgrade`: Pembaruan paket OS rentan (`apt-get install --only-upgrade` / `dnf upgrade`) dengan validasi nama paket ketat tanpa karakter metakarakter shell.
  * `ssh.harden`: Penulisan konfigurasi pengerasan SSH terisolasi di `/etc/ssh/sshd_config.d/99-kawalops.conf` dengan uji sintaks `sshd -t`.
  * `nginx.headers`: Penerapan snippet security headers standar disertai verifikasi `nginx -t`.
  * `firewall.rule`: Penutupan port rentan via `ufw`/`firewalld` dilengkapi mekanisme anti-lockout agar port SSH aktif tidak pernah terblokir.
  * `service.restart`: Restart terbatas hanya pada layanan sistem yang masuk daftar putih.
* **Human-in-the-Loop (HITL) Approval & Auto-Rollback:** Setiap eksekusi perbaikan wajib melewati persetujuan manual (Pessimistic Confirmation + MFA oleh role Owner/Admin; paket Pro/Ultra mendukung 2-Person Approval). Sebelum menerapkan perubahan, Agent membuat snapshot konfigurasi lokal, melakukan dry-run validasi, dan menjalankan *automatic rollback* apabila healthcheck layanan gagal.
* **Efisiensi Biaya AI pada VPS 4 GB:** Inferensi AI dijalankan melalui External Managed LLM API (0 MB tambahan RAM di VPS) dipadukan dengan PostgreSQL Semantic Caching agar panduan perbaikan CVE umum dapat dipakai ulang lintas tenant dan menjaga margin keuntungan SaaS.

---

## 6. Guardrail Keamanan, Privasi & Legalitas

* **Verifikasi Kepemilikan Target (Anti-Abuse):** Setiap domain publik atau alamat IP wajib melewati validasi kepemilikan sebelum pemindaian eksternal diizinkan berjalan. Metode validasi mencakup: DNS TXT Record, verifikasi via HTTP file hosting, atau validasi instan via Server Agent yang terhubung pada host target.
* **Perlindungan Supply-Chain Agent & Anti-Upload Skrip Berbahaya:** Meniadakan secara mutlak fitur upload/eksekusi skrip bebas maupun *arbitrary remote shell* (RCE). Fitur perbaikan hanya berjalan bila diaktifkan lokal oleh pemilik server dan dibatasi pada katalog aksi Allowlisted yang dikompilasi di biner bertanda tangan digital (*code-signed*), dengan komunikasi Mutual TLS (mTLS) dan rotasi sertifikat otomatis.
* **Isolasi Multi-Tenant:** Penegakan isolasi data logis menggunakan Row-Level Security (RLS) pada lapisan basis data, didukung penggunaan worker container ephemeral yang langsung dimusnahkan seketika setelah tugas pemindaian rampung.
* **Audit Trail Komprehensif:** Pencatatan rekaman log yang tidak dapat diubah (*immutable logs*) atas setiap interaksi pengguna, eksekusi pemindaian, perubahan policy, dan pengunduhan laporan untuk kepentingan investigasi kepatuhan.
* **Keamanan Upload & Object Storage (Cloudflare R2):** Seluruh bucket R2 bersifat privat (tanpa akses publik langsung). Proses upload dan download menggunakan S3-compatible Presigned URL berjangka waktu singkat (5–15 menit) dengan validasi ketat terhadap ukuran file dan tipe konten, enkripsi at-rest, isolasi prefix per tenant (`tenant_id/`), serta R2 Lifecycle Policy untuk penghapusan otomatis file biner sementara (`.apk`/`.ipa`).
* **Keamanan Aplikasi Mobile & Kepatuhan Google Play Store:** Token autentikasi wajib disimpan terenkripsi menggunakan Android Keystore (tanpa penyimpanan plaintext di SharedPreferences) dan biner rilis Flutter wajib menggunakan obfuscation (`--obfuscate --split-debug-info`). Untuk mematuhi kebijakan Google Play Store (terkait *dual-use security tools* dan *Play Billing*), aplikasi diposisikan resmi sebagai *Server Monitoring & Security Posture Companion App*, tidak menyertakan kode eksploitasi/scanner di dalam APK, dan manajemen pembayaran langganan B2B dikelola sepenuhnya melalui Web Dashboard (model B2B Companion App tanpa tautan checkout eksternal yang melanggar aturan Play Billing).
* **Guardrail AI & Blokir Pembacaan File Sensitif (Hardcoded Deny-List & Secret Redaction):** Agent memiliki daftar blokir permanen (*hardcoded deny-list*) di level kode biner yang mencegah pembacaan file sensitif seperti `/etc/shadow`, `/etc/gshadow`, `~/.ssh/*`, `*.env`, `*.pem`, `*.key`, berkas database (`/var/lib/postgresql/*`, `/var/lib/mysql/*`), kredensial cloud (`~/.aws/*`, `~/.gcp/*`), serta kode sumber dan data bisnis/PII klien. Seluruh metadata temuan sebelum dikirim ke API LLM wajib melewati *Secret Redaction Pipeline* (DLP) untuk menyamarkan API key, token JWT, password, dan data pribadi (kepatuhan UU PDP). Output AI divalidasi ketat dengan skema JSON terstruktur (anti-*prompt injection*) sehingga AI tidak dapat menciptakan perintah shell baru, dan API LLM dikonfigurasi *Zero Data Retention* (tidak dipakai melatih model).
* **Keamanan Webhook Pembayaran & Transparansi Biaya Admin (BeliBayar):** Seluruh callback/webhook status transaksi dari BeliBayar wajib diverifikasi menggunakan signature kriptografi, validasi kecocokan nominal tagihan, dan idempotency key di sisi Backend Rust untuk mencegah aktivasi ganda atau manipulasi status bayar. Perhitungan biaya admin kanal wajib dilakukan di sisi server (Backend Rust) berdasarkan konfigurasi kanal aktif yang disinkronkan dari BeliBayar agar tidak dapat dimanipulasi dari sisi browser. Seluruh rincian biaya admin dinamis sesuai kanal yang dipilih wajib ditampilkan secara eksplisit pada ringkasan checkout sebelum konfirmasi pembayaran demi kepatuhan transparansi konsumen.

---

## 7. Persyaratan Non-Fungsional (Non-Functional Requirements)

| Kategori | Target / Standar | Keterangan |
| :--- | :--- | :--- |
| **Performa Agent** | RAM < 30 MB, CPU rata-rata < 2%, waktu instalasi < 2 menit | Menjamin zero-disruption terhadap workload server produksi. |
| **Ketersediaan (Availability)** | SLA 99,9% uptime | Berlaku untuk KawalOps Control Plane dan Ingestion Pipeline. |
| **Keamanan Data** | Enkripsi AES-256 (At-Rest), TLS 1.3 & mTLS (In-Transit) | Proteksi menyeluruh pada database, token rahasia, dan stream telemetri. |
| **Skalabilitas Telemetry** | Fase Bootstrap (VPS 4 GB): 50–150 active agents (interval metrik 30–60 detik, antrean scan serial 1 worker aktif). Fase Scale-Up: > 10.000.000 events/hari setelah pemisahan node database/time-series. | Ingestion gateway terpisah tanpa membebani database transaksional. |
| **Retensi Data** | Fase Bootstrap (40 GB NVMe + Cloudflare R2): Metrik mentah di VPS 7–14 hari (agregasi per jam 30–90 hari), snapshot CVE berbasis perubahan (diff). File upload `.apk`/`.ipa` di R2 dihapus segera pasca-scan (failsafe Lifecycle Policy 24 jam); laporan PDF, skema OpenAPI/Postman, dan backup DB disimpan di Cloudflare R2. Fase Scale-Up: 30 hari (Standar), 90 hari (Pro), 365+ hari (Enterprise). | Pembersihan otomatis data usang sesuai paket langganan penyewa. |
| **Kepatuhan Privasi** | Sesuai mandat regulasi UU PDP | Penerapan minimalisasi data, kontrol otorisasi ketat, dan dukungan data purging permanen. |
| **Performa & Kompatibilitas Mobile App (Flutter)** | Ukuran rilis AAB < 25 MB, Android 8.0 (API 26)+, cold start < 2 detik, beban tambahan RAM VPS ~0 MB | Menggunakan Firebase Cloud Messaging (FCM) untuk push alert agar hemat baterai perangkat dan tidak membebani VPS 4 GB dengan koneksi background polling/WebSocket persisten. |
| **Perceived Performance & Standar UX (Web & Mobile)** | Respon Optimistic UI < 50 ms, feedback interaksi visual < 100 ms, Cumulative Layout Shift (CLS) < 0,1 (via Skeleton Shimmer), dan pelaporan progres upload/scan real-time | Dijalankan sepenuhnya di sisi klien (React + TanStack Query & Flutter + Riverpod/Dio) sehingga memberikan kesan aplikasi enterprise yang sangat responsif dengan beban RAM tambahan 0 MB di VPS 4 GB. |

---

## 8. Arsitektur Sistem & Rekomendasi Tech Stack

### 8.1 Arsitektur & Tech Stack Tahap Awal (Bootstrap Single-VPS: 4 GB RAM, 4 vCPU, 40 GB NVMe)
Untuk memastikan platform berjalan stabil tanpa *Out-of-Memory* (OOM) pada satu VPS 4 GB RAM, arsitektur tahap awal disederhanakan menjadi **Modular Monolith berbasis Docker Compose**—tanpa Kubernetes, tanpa ClickHouse, tanpa RabbitMQ terpisah, dan tanpa server SSR berat—namun tetap menjaga pemisahan modul kode agar mudah dipecah saat scale-up.

| Komponen | Teknologi Bootstrap | Alokasi RAM & CPU | Alasan Optimasi |
| :--- | :--- | :--- | :--- |
| **OS & Container Runtime** | Ubuntu 24.04 LTS Minimal + Docker Engine + Swap 4 GB (`vm.swappiness=10`) | ~400 MB RAM | Ringan, stabil, dan Swap 4 GB memberi ruang aman ekstra terhadap OOM saat lonjakan memori; `vm.swappiness=10` mencegah kernel terlalu agresif memindahkan memori PostgreSQL ke disk. |
| **Reverse Proxy & Frontend** | Caddy / Nginx + React (Vite Static SPA, Tailwind CSS, TanStack Query) | ~50 MB RAM | Menggantikan Next.js SSR Node server (hemat ~300 MB RAM) sekaligus auto-HTTPS TLS 1.3. TanStack Query mendukung Optimistic UI, caching SWR, dan Skeleton Shimmer di sisi browser tanpa membebani server. |
| **Backend Modular Monolith** | Single Rust Binary — Axum + Tokio + SQLx/SeaORM dengan Struktur Standar Laravel (Controllers, Models, Services, Middleware, Routes, Jobs, Migrations, Config) | ~50–120 MB RAM | Sangat hemat memori (tanpa garbage collector), performa tinggi untuk Control Plane API, Auth, RBAC, Ingestion Gateway, dan Scheduler dalam satu biner; struktur folder bergaya Laravel menjaga keterbacaan kode lintas tim dan lintas AI Coding Agent. |
| **Database & Job Queue** | PostgreSQL 16 (dengan RLS, Table Partitioning / TimescaleDB ringan, & Queue berbasis PostgreSQL `SKIP LOCKED`) | ~800 MB – 1 GB RAM (tuned `shared_buffers` 512 MB) | Menangani data multi-tenant, metrik time-series, sekaligus antrean pekerjaan dalam satu layanan (menghemat > 1,5 GB RAM dibanding ClickHouse + RabbitMQ). |
| **Ephemeral Scanner Worker** | Docker Container terisolasi (`Concurrency = 1`, hard limit `--memory=1024m --cpus=2`) | 0 MB saat idle; maks. 1 GB saat scan aktif | Menjalankan Network Scan, HTTP/API DAST, Mobile Static Analysis, atau 1 sesi Headless Browser secara bergiliran dalam antrean agar tidak pernah menjatuhkan VPS utama. |
| **Object Storage & File Upload** | Cloudflare R2 (S3-Compatible API + Direct Presigned URL) | 0 MB RAM & 0 GB Disk di VPS (Managed Cloud) | Bebas biaya bandwidth keluar (Zero Egress Fees) dengan free tier 10 GB/bulan. Menangani seluruh upload pengguna (`.apk`/`.ipa`, skema OpenAPI/Postman, logo tenant), arsip laporan PDF kepatuhan, distribusi binary Server Agent (auto-update), dan backup terenkripsi PostgreSQL tanpa membebani RAM maupun disk 40 GB NVMe VPS. |
| **Mobile Companion App & Push Alerts** | Flutter (Dart, Riverpod, Dio, Skeletonizer, Android AAB via Play Store) + Firebase Cloud Messaging (FCM) | 0 MB RAM & 0 GB Disk di VPS (memakai REST API Rust yang sama + layanan gratis FCM) | Single codebase hemat biaya pengembangan; rilis langsung ke Android memakai akun Google Play Developer ($25 USD) yang sudah dimiliki tanpa biaya tahunan tambahan, siap ekspansi iOS saat ada revenue. FCM menjaga konsumsi memori VPS 4 GB tetap minimal. |
| **AI Security Copilot Engine** | External LLM API (mis. Gemini Flash API, Zero-Retention) + Deterministic Secret Scrubber + PostgreSQL Semantic Cache | 0 MB RAM & 0 GB Disk di VPS (Managed API + Cache DB) | Memberikan analisis dan panduan perbaikan berbasis AI yang cepat tanpa membutuhkan GPU atau membebani RAM VPS 4 GB; Semantic Cache untuk CVE umum menekan biaya token AI secara drastis. |
| **Payment Gateway & Billing** | [BeliBayar](https://app.belibayar.id) REST API & Webhook (terintegrasi di Backend Rust, Web Checkout Only) | 0 MB RAM & 0 GB Disk di VPS (Managed Payment API) | Mendukung kanal pembayaran lokal Indonesia tanpa biaya tetap bulanan. Kebijakan biaya admin dinamis sesuai kanal pembayaran aktif di `app.belibayar.id` (ditanggung pembeli) menjaga penerimaan bersih Business Owner tetap 100% sesuai harga paket sekaligus mematuhi kebijakan Google Play Billing. |
| **KawalOps Server Agent** | Rust / Go Single Static Binary (`kawalops-agent`) | < 30 MB RAM di sisi klien | Tidak membebani server klien maupun VPS SaaS. |

* **Kapasitas RAM & Batas Beban:** Total pemakaian RAM saat idle sekitar **1,3–1,5 GB** dan saat puncak (1 scan aktif) sekitar **2,4–2,6 GB**, menyisakan ruang aman di bawah 4 GB RAM berkat efisiensi memori Rust.
* **Manajemen Disk 40 GB NVMe & Offloading Cloudflare R2:** Alokasi OS & image Docker (~8–10 GB) ditambah file Swap (4 GB) menyisakan ~26–28 GB ruang efektif yang didedikasikan penuh untuk PostgreSQL dan log operasional. Seluruh upload pengguna (`.apk`/`.ipa`, spesifikasi API, aset organisasi), bukti scan, laporan PDF, distribusi binary Server Agent, dan backup database di-offload sepenuhnya ke Cloudflare R2 menggunakan direct Presigned URL (bypass VPS saat upload) serta dilengkapi Docker log rotation (`max-size 10 MB`) dan R2 Lifecycle Policy penghapusan otomatis pasca-scan.

### 8.2 Jalur Skalabilitas (Upgrade Path Saat Sudah Ada Revenue)

| Tahap Scale-Up | Pemicu Bisnis / Teknis (Trigger) | Langkah Upgrade Infrastruktur |
| :--- | :--- | :--- |
| **Tahap 1 — Pisah Scanner Worker** | Mencapai > 100–150 active agents atau antrean pemindaian Web/Mobile mulai menumpuk. | Tambah 1 VPS khusus Scanner Worker (atau worker on-demand) yang membaca antrean tugas dari VPS utama; VPS utama 4 GB fokus 100% ke Dashboard, API, dan Database. |
| **Tahap 2 — Pisah Database & Retensi Enterprise** | Mencapai > 500 active agents atau klien mulai membeli paket retensi log 90–365 hari. | Upgrade RAM/Disk atau pindah ke Managed PostgreSQL, lalu aktifkan node terpisah untuk ClickHouse/TimescaleDB khusus data time-series dan log audit. |
| **Tahap 3 — Skala Enterprise & Auto-Scaling** | Permintaan scan paralel tinggi dan SLA Enterprise ketat. | Migrasi orkestrasi worker ke Kubernetes / AWS ECS dengan Message Broker terdedikasi (NATS/RabbitMQ) tanpa perlu menulis ulang kode inti Rust. |

---

## 9. Roadmap Pengembangan & Strategi Rilis

| Fase Pengembangan | Alokasi Waktu | Ruang Lingkup & Milestone Fitur | Sasaran Strategis |
| :--- | :--- | :--- | :--- |
| **Fase 1: MVP (Minimum Viable Product)** | Bulan 1 – 3 | Control Plane inti (Auth, RBAC, Multi-Tenancy), KawalOps Server Agent (Telemetri kesehatan, SBOM generation, CVE matching, CIS Benchmarks dasar), Notifikasi dasar (Email & Slack), Dashboard risiko, Mobile Companion App v1 (Flutter Android via Google Play Store: dashboard status server, skor risiko, & push notification FCM untuk server down/CVE kritis). Fondasi UX modern (Skeleton Shimmer, Optimistic UI untuk triage, SWR caching, Toast/Retry, dan Pull-to-Refresh di Web & Flutter). AI Security Copilot v1 (penjelasan CVE & panduan perbaikan siap salin dengan Secret Redaction & Semantic Cache). Integrasi Billing & Payment Gateway BeliBayar (Web Checkout, sinkronisasi kanal & kalkulasi dinamis biaya admin per kanal pembayaran ditanggung pembeli, serta webhook auto-provisioning). | Validasi pasar langsung ke tim DevOps/SRE dengan meminimalkan risiko kepatuhan pemindaian eksternal. |
| **Fase 2: Growth & AppSec Engine** | Bulan 4 – 6 | Mekanisme verifikasi kepemilikan target, External Network Scanner, Web & API DAST (Crawling modern & Authenticated Scan), Mobile Static Analysis (`.apk` & `.ipa`), Correlation Engine v1, Generator laporan PDF kepatuhan (UU PDP & ISO 27001), Mobile App v2 (triage status temuan Web/API/Mobile, pemicu on-demand scan, preview/unduh laporan PDF via R2, & kunci biometrik). Determinate Progress Bar untuk direct upload `.apk`/`.ipa`/API ke R2, Multi-Stage Scan Queue Stepper, serta progres generate laporan PDF. Opt-In Safe 1-Click Agent Remediation (Allowlisted Playbooks: `pkg.upgrade`, `ssh.harden`, `nginx.headers`, `firewall.rule` dengan HITL Approval & Auto-Rollback). | Ekspansi kapabilitas ke ranah Application Security dan pemenuhan kebutuhan kepatuhan regulasi lokal. |
| **Fase 3: Enterprise & Platform Expansion** | Bulan 7 – 12 | Real-time File Integrity Monitoring (FIM), deteksi anomali proses host, integrasi CI/CD & Ticketing (Jira/GitHub Issues), SSO/SAML, Portal pemesanan add-on PTaaS terintegrasi, riset/implementasi Mobile Dynamic Analysis, Ekspansi Mobile App ke iOS (Apple App Store) dari codebase Flutter yang sama beserta dukungan SSO. 2-Person Approval Workflow (Pro/Ultra) dan Custom Allowlisted Playbook Review untuk klien Enterprise. | Akuisisi segmen enterprise dan monetisasi model hybrid SaaS + PTaaS. |

> **Catatan Operasional Fase 1 & 2 di VPS Awal:** Seluruh fitur Fase 1 (MVP) dan Fase 2 (External Scanner, Web/API DAST, Mobile Static Analysis) dirancang berjalan di atas satu VPS 4 GB RAM / 4 vCPU / 40 GB NVMe menggunakan Docker Compose dengan batasan `concurrency scanner = 1` dan retensi metrik awal 7–14 hari. Fitur Mobile Dynamic Analysis (cloud emulator) dan retensi log jangka panjang baru diaktifkan setelah masuk Tahap Scale-Up berbekal pendapatan pelanggan.

---

## 10. Model Bisnis, Monetisasi & KPI Keberhasilan

### 10.1 Struktur 5 Paket Harga & Tabel Perbandingan Nilai Pengguna
Menyediakan 5 tingkatan paket transparan dalam Rupiah yang jauh lebih hemat dibanding merekrut staf DevSecOps internal (hemat hingga 92,5% vs Rp 8.000.000/bulan pada paket Plus) maupun membeli alat keamanan enterprise global (hemat hingga 81,2% vs ~Rp 3.200.000/bulan). Tersedia juga opsi **Bayar Tahunan Hemat 20% (Gratis 2,4 Bulan)** untuk memperkuat arus kas awal bisnis.

| Fitur / Kuota | Lite (Rp 150.000/bln) | Standar (Rp 300.000/bln) | Plus — Best Value (Rp 600.000/bln) | Pro (Rp 1.500.000/bln) | Ultra (Rp 3.000.000/bln) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Target Pengguna** | Solo Dev, UMKM, Website Bisnis | Startup Awal & Toko Online | Startup Bertumbuh & UKM Digital | Mid-Market, Fintech, Software House | Enterprise & Multi-Brand Group |
| **Biaya Efektif per Server** | Rp 75.000 / server | Rp 60.000 / server (Hemat 20%) | Rp 50.000 / server (Hemat 33,3%) | Rp 42.857 / server (Hemat 42,9%) | Rp 37.500 / server (Hemat 50%) |
| **Kuota Active Server Agent** | 2 Server | 5 Server | 12 Server | 35 Server | 80 Server (+ Add-on fleksibel) |
| **Web, Network & API DAST** | 1 Domain (Mingguan) | 3 Domain (Authenticated Scan) | 8 Domain (Harian + Correlation Engine) | 25 Domain (Antrean Prioritas) | 60 Domain (Dedicated Priority) |
| **Mobile Static Scan (`.apk`/`.ipa`)** | 1x / bulan | 3x / bulan | 10x / bulan (termasuk CI/CD) | 30x / bulan | 100x / bulan (Fair Usage) |
| **AI Security Copilot (Perbaikan)** | 20 query / bulan (Panduan Fix) | 75 query / bulan | 250 query / bulan | 800 query / bulan | 2.000 query / bulan |
| **Safe 1-Click Agent Remediation** | Panduan Manual (Read-Only) | Maks. 10 aksi / bln (Allowlisted) | Unlimited (Allowlisted + Auto-Rollback) | Unlimited + 2-Person Approval | Unlimited + Custom Allowlist Review |
| **Retensi Metrik & Laporan** | 7 hari metrik / 30 hari laporan | 14 hari metrik / 60 hari laporan | 30 hari metrik / 90 hari laporan | 90 hari metrik / 180 hari laporan | 365 hari penuh |
| **Laporan Kepatuhan (PDF)** | Ringkasan Teknis Dasar | Executive & Technical PDF | Templat UU PDP & ISO 27001 | Lengkap (UU PDP, ISO 27001, OJK/BI) | Kustom Audit + Diskon Add-on PTaaS |
| **Anggota Tim, Notifikasi & Integrasi** | 1 User, Email, Mobile App (FCM) | 3 User, Slack/Teams/Telegram | 5 User (RBAC), Jira & GitHub Issues | 15 User, FIM Real-Time, SIEM/Webhook | Unlimited User, SSO/SAML, SLA Khusus |
| **Harga Tahunan (Diskon 20%)** | Rp 1.440.000 / thn | Rp 2.880.000 / thn | Rp 5.760.000 / thn | Rp 14.400.000 / thn | Rp 28.800.000 / thn |
| **Total Bayar di BeliBayar (Admin Dinamis Ditanggung Pembeli)** | Rp 150.000 + Biaya Kanal BeliBayar | Rp 300.000 + Biaya Kanal BeliBayar | Rp 600.000 + Biaya Kanal BeliBayar | Rp 1.500.000 + Biaya Kanal BeliBayar | Rp 3.000.000 + Biaya Kanal BeliBayar |

* **Catatan Layanan Add-on (Upsell):** Tambahan active agent di luar kuota, ekstensi retensi log audit khusus, serta layanan Add-on PTaaS (human pentester bersertifikasi untuk sertifikasi resmi regulator/OJK).
* **Catatan Mekanisme Biaya Admin Dinamis BeliBayar:** Besaran biaya admin tidak dipatok pada satu angka persentase tetap, melainkan mengikuti tarif dinamis dari masing-masing kanal pembayaran aktif yang tersedia di [BeliBayar](https://app.belibayar.id) (misalnya QRIS, Virtual Account Bank, E-Wallet, atau kanal ritel lainnya yang memiliki tarif persentase $r$, tarif tetap/flat $F$, atau kombinasi $r + F$). Saat pembeli memilih kanal pembayaran di layar Web Checkout, Backend Rust menghitung total tagihan secara otomatis:
  1. Jika BeliBayar menerapkan fitur *fee pass-through* bawaan yang membebankan biaya ke pelanggan:
     $$\text{Total Bayar} = \text{Harga Paket} + (\text{Harga Paket} \times r) + F$$
  2. Jika BeliBayar memotong biaya kanal dari total bruto transaksi, Backend Rust menerapkan rumus *gross-up* dinamis agar dana bersih yang diterima Business Owner tetap tepat 100% sesuai harga paket tanpa selisih potongan:
     $$\text{Total Bayar} = \left\lceil \frac{\text{Harga Paket} + F}{1 - r} \right\rceil$$

### 10.2 Unit Economics & Proyeksi Keuntungan Business Owner
Asumsi biaya konservatif: biaya Payment Gateway (BeliBayar) di sisi Business Owner sebesar **Rp 0 (0%)** karena seluruh biaya admin transaksi yang bersifat dinamis mengikuti kanal pembayaran di `app.belibayar.id` ditanggung 100% oleh pembeli; biaya AI API blended Rp 30/query (dengan Semantic Cache); serta biaya variabel R2/komputasi marginal Rp 1.500/agent dan Rp 1.000/domain. Biaya infrastruktur tetap tahap Bootstrap sebesar Rp 200.000/bulan (1 VPS 4 GB ~Rp 150.000 + Domain/Email ~Rp 50.000; Cloudflare R2 Free Tier 10 GB = Rp 0).

* **Contribution Margin per Paket (Net 100% Harga Paket Diterima):** Lite Rp 145.400 (96,9%), Standar Rp 287.250 (95,8%), Plus Rp 566.500 (94,4%), Pro Rp 1.398.500 (93,2%), dan Ultra Rp 2.760.000 (92,0%).
* **Titik Impas (Break-Even Point) Bootstrap:** Hanya membutuhkan **2 pelanggan Lite** (BEP eksak 1,38 pelanggan) atau **1 pelanggan Standar** (BEP eksak 0,70 pelanggan) untuk menutup 100% biaya tetap VPS bulanan.

| Tahap Operasional | Komposisi Klien & Active Agent | Pendapatan Bulanan (MRR) | Total Biaya (Infra + Variabel COGS) | Profit Operasional Bersih / Bulan | Margin & ARR |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tahap 1: Bootstrap (1 VPS 4 GB)** | 21 Klien (10 Lite, 6 Standar, 4 Plus, 1 Pro) — 133 Agents | Rp 7.200.000 | Rp 558.000 (Fixed Rp 200.000 + Var Rp 358.000) | Rp 6.642.000 | Margin 92,3% (ARR Rp 86.400.000) |
| **Tahap 2: Growth (2 VPS — Pisah Worker)** | 55 Klien (25 Lite, 18 Standar, 10 Plus, 2 Pro) — 330 Agents | Rp 18.150.000 | Rp 1.532.500 (Fixed Rp 650.000 + Var Rp 882.500) | Rp 16.617.500 | Margin 91,6% (ARR Rp 217.800.000) |
| **Tahap 3: Scale (Managed DB + ClickHouse + Worker)** | 100 Klien (40 Lite, 30 Standar, 20 Plus, 8 Pro, 2 Ultra) — 910 Agents | Rp 45.000.000 | Rp 6.028.500 (Fixed Rp 3.500.000 + Var Rp 2.528.500) | Rp 38.971.500 | Margin 86,6% (ARR Rp 540.000.000) |

### 10.3 Metrik Keberhasilan (KPI)
* **Time-to-First-Value (TTFV):** Pengguna baru mampu melihat ringkasan metrik kesehatan server atau temuan kerentanan awal di dashboard dalam waktu kurang dari 5 menit sejak pendaftaran akun.
* **Akurasi Temuan (False Positive Rate):** Rasio false positive pada temuan tingkat keparahan High dan Critical dapat ditekan di bawah 5% melalui mekanisme korelasi konteks agent.
* **Metrik Adopsi & Pertumbuhan:** Target konversi free-trial ke paket berbayar mencapai > 15%, Net Revenue Retention (NRR) > 110%, dan churn rate bulanan di bawah 2%.
* **Efisiensi Unit Ekonomi:** Biaya komputasi cloud per active agent dan per siklus scanning dioptimalkan guna menjaga Gross Margin SaaS di atas 75%.

---

## 11. Analisis Risiko Utama & Strategi Mitigasi

| Risiko Potensial | Dampak Terhadap Bisnis / Operasional | Strategi Mitigasi Terencana |
| :--- | :--- | :--- |
| **Penyalahgunaan Platform untuk Pemindaian Ilegal (Abuse)** | Pemblokiran IP scanning oleh provider cloud (AWS/GCP), potensi tuntutan hukum dari pihak ketiga target scan. | Wajib verifikasi kepemilikan aset (DNS TXT, HTTP token, atau Server Agent) sebelum scanning diizinkan; audit trail aktivitas pengguna; rate limiting ketat. |
| **Kompromi Keamanan pada Agent (Supply-Chain Attack)** | Ancaman penetrasi host klien, potensi catastrophic failure pada reputasi dan kelangsungan bisnis produk. | Agent dirancang beroperasi secara read-only tanpa kapabilitas remote shell/RCE; biner bertanda tangan digital (code-signed); komunikasi mTLS dengan otorisasi terbatas. |
| **Pembengkakan Biaya Infrastruktur Data Log & Scanner** | Tergerusnya gross profit margin saat volume data telemetri dan intensitas pemindaian meningkat drastis. | Mengadopsi ClickHouse/TimescaleDB untuk kompresi data efisien; penggunaan worker kontainer ephemeral yang langsung terminasi; penegakan kuota retensi data. |
| **Ekspektasi Keliru Klien Terhadap Pengujian Otomatis** | Kekecewaan klien saat menghadapi audit sertifikasi formal karena mengira automated scanning setara pentest manual. | Klarifikasi positioning produk secara eksplisit pada UI dashboard dan laporan PDF; penyediaan opsi layanan add-on PTaaS bersama mitra profesional. |
| **Keterbatasan Resource VPS Awal (OOM saat DAST/Chromium atau Disk 40 GB NVMe penuh)** | Downtime Control Plane dan terputusnya koneksi telemetri Server Agent. | Terapkan Docker memory/CPU hard limit pada worker scanner (maks. 1 GB RAM, 2 vCPU, concurrency = 1), optimalkan Swap 4 GB (`vm.swappiness=10`, `vm.vfs_cache_pressure=50`), konfigurasi log rotation ketat, offload seluruh file upload (`.apk`/`.ipa`, skema API), laporan PDF, distribusi binary agent, dan backup ke Cloudflare R2 via direct Presigned URL dengan Lifecycle Policy auto-delete, serta pasang alert pemakaian RAM/Disk internal di ambang 80% sebagai sinyal trigger upgrade. |
| **Penyalahgunaan AI (Prompt Injection), Eskalasi Akses Remediation, atau Kebocoran File Sensitif Klien** | Kerusakan konfigurasi server produksi klien, eksekusi perintah berbahaya, atau pelanggaran privasi UU PDP akibat file rahasia terbaca/terkirim ke AI. | Terapkan opt-in lokal untuk mode remediation, larang mutlak upload/eksekusi skrip bebas (hanya Allowlisted Playbooks terkompilasi & code-signed), aktifkan hardcoded file deny-list (`.env`, `.ssh`, `/etc/shadow`, DB) pada Agent, jalankan Secret Redaction Pipeline sebelum inferensi LLM Zero-Retention, wajibkan HITL Approval + MFA + auto-rollback, serta batasi kuota query AI per paket. |
| **Penolakan atau Penangguhan Review Google Play Store (Dual-Use Security Tools, Play Billing, & Closed Testing)** | Penundaan peluncuran aplikasi Android atau sanksi/suspend pada akun Google Play Developer. | Posisikan deskripsi dan metadata Play Store secara jelas sebagai *Server Monitoring & Security Posture Companion App* (hindari istilah hacking/exploit); pastikan tidak ada modul scanner berjalan di ponsel; sediakan akun demo khusus untuk tim reviewer Google Play; terapkan model B2B companion (tanpa alur checkout langganan web di dalam aplikasi Android); dan siapkan fase closed testing sesuai ketentuan akun developer personal jika berlaku. |