# Tasks

## 1. Dukungan Backend untuk Perangkat FCM Mobile Companion

- [x] 1.1 Buat migrasi tabel `mobile_devices` (penyimpanan token FCM per `user_id` & `tenant_id` terproteksi PostgreSQL RLS) beserta endpoint registrasi dan pencabutan token perangkat saat logout
- [x] 1.2 Integrasikan pengirim FCM HTTP v1 ke dalam job notifikasi asinkron di `backend/src/app/jobs/` untuk alert server offline, lonjakan CPU/RAM/Disk, dan temuan CVE `Critical` baru dengan pengelompokan severity

## 2. Web Dashboard SPA (`frontend/` — React Vite + Tailwind + TanStack Query)

- [x] 2.1 Inisialisasi proyek `frontend/` (React + TypeScript + Vite + Tailwind CSS + TanStack Query), konfigurasi desain mode terang/gelap, Top Progress Bar, Error Boundaries modular, Actionable Empty States, dan komponen dasar Skeleton Shimmer (CLS < 0,1)
- [x] 2.2 Implementasikan halaman Login, pendaftaran/verifikasi wajib MFA, serta manajemen sesi & guard rute RBAC
- [x] 2.3 Implementasikan Executive Risk & Server Health Dashboard, wizard onboarding instalasi 1 baris `kawalops-agent`, dan halaman detail telemetri server
- [x] 2.4 Implementasikan tabel & drawer detail temuan kerentanan lengkap dengan mutasi *Optimistic UI* (< 50 ms + auto-rollback & toast Retry) untuk triage dasar, alur *Pessimistic Confirmation* untuk `Accepted Risk`/revokasi mTLS/hapus aset/RBAC, serta panel panduan siap salin AI Security Copilot v1
- [x] 2.5 Implementasikan halaman pengaturan kanal notifikasi (Email & Slack), penampil `audit_logs`, dan halaman **BeliBayar Web Checkout** dengan pembaruan real-time rincian biaya admin dinamis per kanal pembayaran

## 3. Mobile Companion App v1 (`mobile/` — Flutter Android-First)

- [x] 3.1 Inisialisasi proyek `mobile/` (Flutter, `Riverpod`, `Dio`, `Skeletonizer`, `flutter_secure_storage`, `firebase_messaging`) dengan konfigurasi minimum Android 8.0 (API 26)+ dan tema gelap/terang operasional
- [x] 3.2 Implementasikan autentikasi ber-MFA, penyimpanan token sesi terenkripsi di Android Keystore (`flutter_secure_storage` tanpa plaintext `SharedPreferences`), kunci biometrik lokal, dan penanganan *Offline/Reconnecting Banner*
- [x] 3.3 Implementasikan layar Executive Security Posture, daftar & metrik kesehatan server (CPU, RAM, Disk, status aktif/offline), detail temuan + panduan AI Copilot v1, dan aksi cepat triage dengan `Skeletonizer` shimmer, Pull-to-Refresh, Haptic Feedback halus, serta Optimistic Badge Clearing
- [x] 3.4 Integrasikan penanganan push notification FCM (foreground/background/deep-link ke insiden) dan audit seluruh layar/dependensi untuk memastikan nol modul scanner lokal serta nol alur/tautan checkout langganan web (patuh Google Play Billing & Dual-Use Policy)

## 4. Verifikasi Build, Kepatuhan UX/Play Store, & Dokumentasi Handoff

- [x] 4.1 Jalankan verifikasi `npm run build` (menghasilkan `frontend/dist` beserta pengujian unit/komponen rollback Optimistic UI) di `frontend/`, `flutter analyze` & `flutter test` (beserta verifikasi konfigurasi build `.aab` `--obfuscate --split-debug-info` < 25 MB) di `mobile/`, dan `cargo test` di `backend/`
- [x] 4.2 Perbarui Bagian 3 (AI Changelog) dan Bagian 4 (Next Steps) pada `docs/AI_HANDOFF.md`
