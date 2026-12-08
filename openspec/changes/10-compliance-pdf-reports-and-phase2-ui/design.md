# Design

## Context

Change `10` menutup Fase 2 dengan mengintegrasikan seluruh sinyal keamanan (Server Agent, External Web/Network/API, Mobile Static Analysis, dan Safe Remediation) menjadi Laporan PDF Kepatuhan siap regulator serta antarmuka end-to-end di Web & Android. Tantangan arsitekturalnya adalah menghasilkan PDF profesional tanpa meledakkan RAM VPS 4 GB, menampilkan progress bar upload direct-to-R2 0–100% di React tanpa melewati Backend Rust, serta memastikan kemampuan unduh PDF & monitor scan pada aplikasi Flutter tetap bersih dari kebijakan terlarang Google Play.

## Goals / Non-Goals

**Goals:**
- Merender PDF kepatuhan di Backend Rust menggunakan crate pure-Rust yang ringan di RAM tanpa Chromium/Java, lalu langsung mengunggah hasilnya ke R2.
- Menampilkan progres *Determinate Upload* (0–100%), *Multi-Stage Queue Stepper* (`Concurrency = 1`), dan status generasi PDF real-time di Web SPA & Flutter.
- Memisahkan ketat aksi berisiko (`Verify Target`, `Trigger Scan`, `Approve Remediation + MFA`, `Generate Report`) di bawah *Pessimistic Confirmation*.
- Menjamin aplikasi Android `.aab` (`mobile/`) tetap bebas scanner lokal dan bebas tautan checkout BeliBayar.

**Non-Goals:**
- Tidak menjalankan Headless Chromium atau LibreOffice untuk mengonversi HTML/DOCX menjadi PDF di VPS 4 GB.
- Tidak mengirim file `.apk`/`.ipa`/skema API melalui proxy endpoint Backend Rust saat upload berlangsung.

## Decisions

1. **Generator PDF Murni Rust & Pemetaan Klausul Regulasi Deterministik:**
   - *Keputusan:* `PdfReportGeneratorService` memakai pustaka PDF murni Rust (rendering vektor/teks langsung ke stream memori `Vec<u8>`) untuk membangun ringkasan eksekutif, matriks skor risiko, daftar temuan tersensor DLP, log remediasi, serta tabel pemetaan klausul **UU PDP**, **ISO 27001 Annex A**, dan **POJK/BI**. `ComplianceMapperService` membaca pemetaan klausul statis terversioning dan membatasi jenis template sesuai paket (`Trial`: ditolak `403`; `Lite`: ringkasan teknis; `Standar`: eksekutif + teknis; `Plus`: UU PDP & ISO 27001; `Pro`/`Ultra`: lengkap termasuk OJK/BI). Setiap PDF menyertakan kotak disclaimer eksplisit posisi *Continuous Automated Testing* vs manual pentest/PTaaS.
   - *Alasan:* Konsumsi memori jauh di bawah `MemoryMax=256M` (atau worker terpisah < 100 MB) dan 0 GB disk permanen di VPS 40 GB NVMe.
2. **Direct-to-R2 Upload dengan `XMLHttpRequest` Progress Callback (`frontend/`):**
   - *Keputusan:* Komponen `DeterminateUploadBar` mengunggah file `.apk`/`.ipa` dan skema OpenAPI/Postman secara langsung ke PUT Presigned URL Cloudflare R2 menggunakan `XMLHttpRequest` agar event `xhr.upload.onprogress` menghasilkan progress bar akurat `0–100%` (menampilkan MB terunggah dan tombol `AbortController`/batal). Backend hanya menerbitkan URL dan melakukan verifikasi `HEAD` di akhir upload.
   - *Alasan:* Menjaga 0 MB buffer upload di Backend Rust dan responsivitas UI tinggi.
3. **Alur Persetujuan Safe Remediation & Pemantauan Multi-Stage Stepper:**
   - *Keputusan:* Di `frontend/`, tombol 1-Click Remediation hanya tampil apabila host memiliki agent aktif dengan flag `remediation_mode = 'remediate-allowlisted'` dan user memegang izin `remediation.execute` (`Owner`/`Admin`/`DevOps`). Modal konfirmasi menampilkan pratinjau playbook tervalidasi + kolom **TOTP MFA** + tombol dengan *loading spinner* (`Pessimistic Confirmation`). Baik Web maupun Flutter membaca polling progres bertahap *Multi-Stage Stepper* yang mencerminkan posisi antrean `Concurrency = 1`.
   - *Alasan:* Transparansi antrean serial VPS dan pertahanan berlapis terhadap klik tidak disengaja atau sesi terbajak.
4. **Kepatuhan Google Play Store pada Penambahan Fitur Android Companion v2:**
   - *Keputusan:* Di `mobile/` v2, fitur pemicu scan hanya memanggil `POST /api/v1/external-scans` untuk aset yang sudah `verified` lewat *Pessimistic Confirmation*, dan pemantau status scan/remediasi murni membaca API JSON. Untuk mengunduh Laporan PDF Kepatuhan via Presigned URL R2 (`report.read`), klien Android mengunduh stream PDF langsung dari URL bertanda tangan R2 melalui `Dio` ke cache internal aplikasi dan membukanya via viewer/share sheet PDF native Android — tanpa menambahkan `webview_flutter` atau `url_launcher` yang dapat mengarah ke situs web checkout, serta memblokir akses modul upload `.apk` lokal dari APK Flutter.
   - *Alasan:* Menghilangkan celah penolakan Google Play Billing Policy maupun Dual-Use Policy.

## Risks / Trade-offs

- **[Risiko] CORS pada bucket Cloudflare R2 memblokir PUT direct upload dari browser Web Dashboard (`frontend/`):**
  - *Mitigasi:* Mendokumentasikan aturan CORS bucket R2 (`PUT`, `GET`, origin domain KawalOps HTTPS, header `Content-Type`) dalam checklist konfigurasi R2 serta menangani error CORS/upload secara informatif di UI Web dengan tombol retry.
- **[Risiko] Pertambahan ukuran `.aab` Android melebihi 25 MB saat menambah viewer/penangan PDF di `mobile/`:**
  - *Mitigasi:* Menggunakan intent/share PDF native OS atau renderer ringan dengan `--obfuscate --split-debug-info` + R8 shrinking dan memverifikasi ukuran akhir `.aab` wajib tetap `< 25 MB` pada Task `4.1`.
