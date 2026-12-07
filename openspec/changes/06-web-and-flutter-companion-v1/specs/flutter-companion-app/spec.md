# Spec Delta

## Purpose

Menyediakan aplikasi pendamping seluler Android (`Flutter`) yang aman, ringan, dan hemat resource VPS melalui notifikasi push Firebase Cloud Messaging (FCM) untuk pemantauan on-call kesehatan server serta triage cepat insiden dengan kepatuhan penuh terhadap kebijakan Google Play Store.

## ADDED Requirements

### Requirement: Keamanan Sesi Android Keystore, MFA, dan Build Obfuscated AAB
Aplikasi Mobile Companion Flutter MUST mengintegrasikan alur login ber-MFA, menyimpan seluruh token sesi secara terenkripsi menggunakan Android Keystore (`flutter_secure_storage`) tanpa pernah menulis token plaintext ke `SharedPreferences`, mendukung kunci biometrik lokal, dan dikompilasi sebagai Android App Bundle (`.aab` < 25 MB, Android 8.0 / API 26+) dengan flag `--obfuscate --split-debug-info`.

#### Scenario: Penyimpanan terenkripsi kredensial sesi pasca-verifikasi MFA
- **WHEN** pengguna berhasil menyelesaikan login dan verifikasi OTP MFA pada aplikasi Android
- **THEN** aplikasi MUST menyimpan token sesi hanya di dalam penyimpanan terenkripsi berbasis Android Keystore dan membuka akses layar operasional dalam waktu *cold start* target < 2 detik

### Requirement: Notifikasi Push Real-Time via FCM Tanpa Membebani VPS 4 GB
Sistem SHALL mengirimkan peringatan insiden berprioritas tinggi (server offline, lonjakan anomali CPU/RAM/Disk, dan temuan CVE `Critical` baru) melalui **Firebase Cloud Messaging (FCM)** yang dikelompokkan berdasarkan tingkat keparahan, tanpa menjalankan koneksi background polling atau WebSocket persisten dari perangkat seluler ke VPS 4 GB.

#### Scenario: Penerimaan push alert FCM saat server produksi offline
- **WHEN** Backend Rust mendeteksi sebuah Server Agent pada environment `Production` berubah status menjadi `Offline`
- **THEN** worker notifikasi MUST mengirimkan pesan prioritas tinggi melalui FCM ke perangkat terdaftar milik anggota tenant yang berwenang, dan ketukan pada notifikasi langsung mengarahkan pengguna ke layar detail kesehatan server terkait

### Requirement: Monitoring Kesehatan Server, Triage Cepat, dan Pola UX Native Mobile
Aplikasi Flutter SHALL menyediakan tampilan ringkas postur risiko global, status server aktif/offline beserta metrik CPU/RAM/Disk, detail temuan & panduan AI Copilot v1, serta perubahan status triage tiket dengan dukungan `Skeletonizer` shimmer, *Optimistic UI* + *auto-rollback* pada triage non-destruktif, *Pull-to-Refresh*, *Haptic Feedback* halus, *Offline/Reconnecting Banner*, dan mode gelap/terang.

#### Scenario: Ketahanan antarmuka saat perangkat kehilangan koneksi internet
- **WHEN** perangkat pengguna kehilangan koneksi jaringan saat memantau dashboard atau mencoba mengubah status triage temuan
- **THEN** aplikasi MUST menampilkan *Offline/Reconnecting Banner* non-blocking, tetap menyajikan data terakhir dari cache lokal Riverpod, dan membatalkan (*rollback*) mutasi optimistik yang gagal disertai snackbar tombol `Retry`

### Requirement: Kepatuhan Mutlak Google Play Billing dan Dual-Use Security Policy
Aplikasi Android Flutter MUST diposisikan dan dibangun murni sebagai **B2B Server Monitoring & Security Posture Companion App** yang TIDAK menyertakan modul pemindaian/eksploitasi keamanan di dalam paket aplikasi serta TIDAK memuat alur pembayaran, tombol upgrade berbayar, maupun tautan eksternal menuju Web Checkout BeliBayar.

#### Scenario: Pemeriksaan bebas modul scanner dan bebas tautan checkout eksternal
- **WHEN** paket aplikasi Flutter Android diinspeksi pada seluruh layar, rute navigasi, dan dependensinya untuk kesiapan review Google Play Store
- **THEN** aplikasi MUST hanya berkomunikasi sebagai klien pembaca/triage ke REST API Backend Rust tanpa modul scanner lokal dan tanpa satupun komponen UI atau tautan yang mengarahkan pengguna ke halaman pembayaran langganan eksternal
