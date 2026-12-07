# Proposal

## Why

Agar nilai penuh Control Plane, telemetri `kawalops-agent`, AI Security Copilot v1, dan checkout dinamis BeliBayar dapat dirasakan langsung dengan *Time-to-First-Value* (TTFV) < 5 menit tanpa menambah beban RAM di VPS 4 GB, KawalOps membutuhkan antarmuka **Web Dashboard (React Vite Static SPA)** dan **Mobile Companion App v1 (Flutter Android-first)** yang responsif serta patuh mutlak terhadap kebijakan Google Play Store.

## What Changes

- Membangun **Web Dashboard SPA** di `frontend/` menggunakan **React + Vite + Tailwind CSS + TanStack Query** (disajikan statis dari `frontend/dist` oleh Nginx native tanpa server Node.js SSR) yang mencakup: autentikasi + setup/verifikasi MFA, Executive Risk & Server Health Dashboard, onboarding instalasi 1 baris `kawalops-agent`, daftar & triage temuan kerentanan beserta panel AI Security Copilot v1, pengaturan RBAC/kanal notifikasi (Email & Slack)/Audit Log, serta halaman **BeliBayar Web Checkout** dengan rincian biaya admin dinamis real-time.
- Membangun **Mobile Companion App v1** di `mobile/` menggunakan **Flutter** (`Riverpod`, `Dio`, `Skeletonizer`, `Firebase Cloud Messaging / FCM`, `flutter_secure_storage` berbasis Android Keystore) untuk distribusi Android App Bundle (`.aab` < 25 MB dengan obfuscation) yang mencakup: login MFA aman, push alert real-time FCM (server offline, lonjakan CPU/RAM/Disk, CVE Critical baru), ringkasan postur eksekutif & kesehatan server, serta triage cepat insiden.
- Menerapkan standar UX terpadu sesuai PRD Bagian 5.7 & 7 pada kedua klien: **Skeleton Shimmer Loading** (CLS < 0,1, tanpa *full-page blocking spinner*), **Optimistic UI (< 50 ms + automatic rollback & Retry/Undo toast)** khusus aksi berisiko rendah, serta **Pessimistic Confirmation** untuk aksi kritis keamanan, akses, dan pembayaran.
- Menegakkan kepatuhan penuh **Google Play Billing & Dual-Use Security Policy** pada aplikasi Android Flutter: diposisikan tegas sebagai *Server Monitoring & Security Posture Companion App*, bebas modul scanner/eksploitasi lokal di APK/AAB, dan bebas dari alur maupun tautan checkout langganan web.

## Capabilities

### New Capabilities
- `web-dashboard-spa`: Aplikasi Web Dashboard React Vite Static SPA + Tailwind CSS + TanStack Query dengan Skeleton Shimmer, Optimistic UI terukur, Pessimistic Confirmation aksi kritis, panel AI Copilot v1, dan Web Checkout dinamis BeliBayar.
- `flutter-companion-app`: Aplikasi Mobile Companion v1 Flutter Android-first dengan penyimpanan sesi Android Keystore, push alert FCM hemat resource VPS, monitoring kesehatan server & triage cepat, serta kepatuhan penuh kebijakan Google Play Store.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):** Direktori baru `frontend/` (aplikasi React Vite SPA dengan output `frontend/dist`), direktori baru `mobile/` (aplikasi Flutter Android-first), integrasi pengiriman push notification FCM di `backend/src/app/services/` & `backend/src/app/jobs/` (beserta migrasi tabel registrasi token perangkat FCM `mobile_devices`), dan penyelarasan root static build `frontend/dist` pada `infra/nginx/kawalops.conf`.
- **Ketergantungan:** Membutuhkan selesainya Change `01` s.d. `05` serta ketersediaan Service Account Firebase (FCM) pada Open Question #4 untuk pengujian pengiriman push notification nyata.
- **Di luar cakupan (Fase 2/3):** Upload biner `.apk`/`.ipa` & skema OpenAPI ke R2 dengan Determinate Progress Bar, Multi-Stage External/AppSec Scan Stepper, preview/unduh laporan PDF kepatuhan di mobile, tombol eksekusi 1-Click Agent Remediation, serta distribusi rilis iOS App Store.
