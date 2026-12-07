# Design

## Context

Change `06` mempertemukan seluruh kapabilitas Backend Rust (`01`–`05`) ke hadapan pengguna akhir (CTO, DevOps/SRE, dan Security Engineer) melalui dua klien resmi: Web Dashboard React Vite SPA dan Mobile Companion App Flutter Android-first. Tantangan arsitektur utamanya adalah menghadirkan pengalaman setara aplikasi enterprise modern (< 50 ms *perceived response*, CLS < 0,1) dengan **0 MB beban RAM tambahan di VPS 4 GB** serta **nol risiko penolakan Google Play Store**.

## Goals / Non-Goals

**Goals:**
- Menyajikan Web SPA murni sebagai berkas statis terkompresi (`frontend/dist` dengan `gzip` via Nginx native) dengan manajemen server-state `TanStack Query`.
- Membangun arsitektur Flutter single-codebase (`Riverpod` + `Dio` + `Skeletonizer`) yang rilis pertamanya menargetkan Android App Bundle (`.aab` < 25 MB, API 26+) namun bebas kode pengunci platform yang menghalangi kompilasi iOS pada Fase 3.
- Mengintegrasikan pengiriman FCM di `backend/src/app/jobs/` untuk perangkat mobile terdaftar yang terisolasi per `tenant_id` via PostgreSQL RLS.
- Menjaga pemisahan ketat mutasi *Optimistic* vs *Pessimistic* dan memisahkan layar/data billing agar klien Android bersih 100% dari rujukan checkout eksternal.

**Non-Goals:**
- Tidak menggunakan Next.js atau SSR Node.js server.
- Tidak membangun fitur Fase 2 di UI v1 (seperti uploader `.apk`/`.ipa` ke R2, stepper DAST scan eksternal, previewer PDF kepatuhan, atau tombol eksekusi 1-Click Playbook Remediation).

## Decisions

1. **Klasifikasi Mutasi Terpusat (`useOptimisticTriage` vs `useAuthoritativeAction`):**
   - *Keputusan:* Di Web (`TanStack Query`) maupun Mobile (`Riverpod`), helper mutasi dibagi secara eksplisit menjadi dua kategori kode:
     - *Optimistic Helpers:* `onMutate` langsung memperbarui cache lokal + menyimpan snapshot sebelumnya, lalu `onError` memulihkan snapshot dan memunculkan toast `Retry`. Dibatasi pada triage status (`Open`/`In Progress`/`Resolved`/`False Positive`), mute/clear badge notifikasi, filter/label, dan tema.
     - *Authoritative (Pessimistic) Helpers:* Mematikan tombol dengan *loading spinner* hingga HTTP 2xx diterima dari Backend Rust sebelum menginvalidasi cache. Wajib untuk MFA, RBAC, `Accepted Risk`, revokasi mTLS Agent, hapus aset, dan checkout BeliBayar.
   - *Alasan:* Mencegah developer atau AI Agent secara tidak sengaja memakai Optimistic UI pada tindakan keamanan/finansial kritis.
2. **Isolasi Kebijakan Google Play Store pada Build & API Mobile:**
   - *Keputusan:* Aplikasi Flutter hanya mengonsumsi endpoint profil companion tanpa metadata harga/URL pembayaran, menggunakan terminologi *Server Health, Telemetry & Security Posture Companion* pada seluruh UI/metadata Play Store, serta menyediakan dukungan konfigurasi akun demo khusus reviewer Google Play.
   - *Alasan:* Memitigasi langsung risiko penolakan/penangguhan akun Google Play Developer (PRD Bagian 6 & 11).
3. **Pengiriman Push Notification FCM via Antrean PostgreSQL `SKIP LOCKED`:**
   - *Keputusan:* Token perangkat FCM disimpan terikat pada `user_id` dan `tenant_id` (dengan pencabutan otomatis saat logout/token invalid), dan pengiriman ke FCM HTTP v1 API diproses oleh background job Rust yang sama dengan sistem alert Email/Slack.
   - *Alasan:* Nol koneksi idle persisten di VPS 4 GB dan hemat baterai perangkat pengguna.

## Risks / Trade-offs

- **[Risiko] Kredensial Firebase (`google-services.json` & Service Account FCM) belum tersedia di repositori lokal:**
  - *Mitigasi:* Tercatat di Open Question #4 pada `docs/AI_HANDOFF.md`. Gunakan adapter `PushNotificationProvider` di Backend Rust dan konfigurasi environment/flavor terpisah di Flutter agar analisis kode (`flutter analyze`) dan pengujian terisolasi tetap dapat diverifikasi bersih sambil menunggu kredensial staging dari Owner.
- **[Risiko] Pembengkakan ukuran bundle Web SPA atau ukuran `.aab` Flutter > 25 MB:**
  - *Mitigasi:* Gunakan *route-based code splitting* pada Vite React SPA, dan aktifkan tree-shaking ikon beserta `--obfuscate --split-debug-info` pada build `.aab` Flutter.
