# Spec Delta

## Purpose

Memperluas antarmuka Web Dashboard React SPA (`frontend/`) dan Flutter Android Companion App v2 (`mobile/`) untuk mengelola verifikasi & pemindaian eksternal/API, Mobile Static Scan via Cloudflare R2, Safe 1-Click Agent Remediation, dan Laporan PDF Kepatuhan sambil menegakkan standar UX (Skeleton Shimmer, Determinate Progress, Multi-Stage Stepper, Optimistic vs Pessimistic) dan kepatuhan Google Play Store.

## ADDED Requirements

### Requirement: Web Dashboard Upload Direct-to-R2 0–100% dan Multi-Stage Queue Stepper
Web Dashboard SPA (`frontend/`) MUST menyajikan wizard verifikasi kepemilikan aset (`DNS TXT`/`HTTP token`) dan tombol trigger scan dengan *Pessimistic Confirmation*, komponen *Determinate Upload Progress Bar* (`0–100%`, ukuran terunggah, tombol batal) yang mengunggah berkas `.apk`/`.ipa` maupun skema OpenAPI/Postman langsung ke Presigned URL R2, serta *Multi-Stage Queue Stepper* yang menampilkan posisi antrean serial VPS `Concurrency = 1`.

#### Scenario: Upload skema atau APK langsung ke R2 dan tampilan progres bertahap serial
- **WHEN** operator mengunggah berkas `.apk` pada halaman Mobile Static Scan dan mengonfirmasi pengiriman scan
- **THEN** UI MUST menampilkan kemajuan persentase `0%`–`100%` langsung ke R2 (termasuk opsi pembatalan sebelum selesai) dan setelah `submit` menampilkan tahapan *Multi-Stage Queue Stepper* (`Menunggu Antrean -> Memverifikasi Aset -> Pemindaian Berjalan -> Korelasi Data -> Selesai`) beserta indikator `Concurrency = 1`

### Requirement: Alur Web Safe 1-Click Remediation HITL dengan Pessimistic Confirmation + MFA
Pada halaman detail temuan di Web Dashboard SPA, tombol pemicu *Safe Allowlisted Remediation* SHALL hanya aktif bila host berjalan dalam `--mode=remediate-allowlisted` serta pengguna berwenang (`remediation.execute`), dan wajib melewati dialog *Pessimistic Confirmation* dengan verifikasi kode TOTP MFA hingga Backend Rust merespons sebelum menampilkan hasil atau status *auto-rollback*.

#### Scenario: Persetujuan Safe Remediation menunggu konfirmasi server dan menampilkan state audit
- **WHEN** operator berizin menyetujui playbook `nginx.headers` dengan memasukkan kode TOTP MFA valid
- **THEN** UI MUST mengunci tombol konfirmasi dengan spinner hingga Backend Rust mencatat `remediation_jobs`, dan setelah dieksekusi menampilkan rincian `before_state`, `after_state`, atau status `rolled_back`

### Requirement: Ekspansi Flutter Android Companion v2 yang Patuh Google Play Store
Aplikasi Flutter (`mobile/`) v2 SHALL mendukung pemantauan status scan eksternal & mobile (`Multi-Stage Queue Stepper`), pemicu *on-demand scan* hanya bagi aset eksternal berstatus `verified` (*Pessimistic Confirmation*), pemantauan status & notifikasi FCM Safe Remediation, serta pengunduhan/pembukaan Laporan PDF Kepatuhan dari Presigned URL R2 — dengan jaminan mutlak tetap **nol modul scanner lokal** dan **nol fitur/tautan checkout BeliBayar** di dalam biner `.aab` (`< 25 MB`).

#### Scenario: Pemeriksaan kepatuhan Play Store dan akses laporan PDF pada Companion App v2
- **WHEN** pengguna memantau progres pemindaian eksternal, memicu scan ulang pada domain terverifikasi, atau mengunduh laporan PDF kepatuhan dari aplikasi Android v2
- **THEN** seluruh aksi scan dan generator PDF MUST berjalan di Backend Rust / R2 tanpa kode pemindaian lokal maupun tautan pembayaran BeliBayar di `mobile/` dan ukuran rilis `.aab` terobfuskasi tetap `< 25 MB`
