# Design

## Context

Berkas biner aplikasi seluler (`.apk` dan `.ipa`) lazimnya berukuran puluhan hingga ratusan megabita. Mengalirkannya melalui Backend Rust (`MemoryMax=256M`) atau menyimpannya di disk VPS 40 GB NVMe akan menguras bandwidth kontrol, memicu OOM, dan menghabiskan penyimpanan PostgreSQL. Selain itu, mengekstrak arsip `.apk`/`.ipa` yang tidak terpercaya membawa risiko *zip bomb* dan *path traversal*, serta berpotensi menemukan API key milik klien yang sensitif bila disimpan mentah ke database temuan.

## Goals / Non-Goals

**Goals:**
- Memastikan seluruh biner upload mengalir langsung klien -> Cloudflare R2 (`0 MB` buffer upload pada Control Plane VPS) dan hanya diunduh ke ruang kerja ephemeral berbatas saat dieksekusi di `systemd-run` (`MemoryMax=1G`, `concurrency = 1`).
- Menjamin paket `Trial` terkunci untuk fitur Mobile Static Scan sebelum URL upload diterbitkan.
- Melindungi worker parser dari arsip manipulatif (*magic-byte spoofing*, *zip bomb*, `../` zip-slip) dan menyamarkan seluruh hardcoded secrets lewat DLP.
- Menghapus berkas `.apk`/`.ipa` dari R2 begitu analisis berakhir sehingga jejak data biner di cloud Storage mendekati nol.

**Non-Goals:**
- Tidak menjalankan eksekusi biner Android/iOS (Dynamic Analysis / Emulator) pada VPS 4 GB Bootstrap.
- Tidak membangun UI progress bar upload di Change ini (disiapkan di Change `10`, sementara kontrak `presign-upload` & `submit` disiapkan di Change ini).

## Decisions

1. **Direct-to-R2 Upload + Validasi Ganda (`Pre-Sign` & `Worker Magic Bytes`):**
   - *Keputusan:* `POST /api/v1/mobile-scans/presign-upload` hanya menerima ekstensi `.apk` atau `.ipa`, `Content-Type` allowlisted (`application/vnd.android.package-archive`, `application/octet-stream`), dan batas ukuran (mis. maks. 150 MB), lalu menerbitkan key unik `tenant_id/mobile-scans/<scan_id>/<uuid>.apk|ipa` ber-TTL 5–15 menit. Ketika klien memanggil `submit`, worker memverifikasi header S3 `HEAD` serta memeriksa 4 byte awal file (`PK\x03\x04`) saat ekstraksi di dalam cgroup `systemd-run`.
   - *Alasan:* Mencegah penyalahgunaan bucket R2 sebagai penyimpanan file acak dan memastikan file bukan *zip bomb* atau skrip terselubung.
2. **Ekstraksi Aman Terkendali Anti-Zip-Bomb di Memori/Tmp Ephemeral:**
   - *Keputusan:* Ekstraktor ZIP membatasi jumlah entri maksimum (mis. <= 20.000 entri), menolak path berisi `..` atau root absolut, membatasi rasio dekompresi dan ukuran terdekompresi per entri serta kumulatif (mis. <= 512 MB dalam batas `MemoryMax=1G`), dan hanya membaca target analisis (`AndroidManifest.xml`, `Payload/*.app/Info.plist`, string resource, serta pola token pada `classes*.dex`/binary string slice). Direktori ephemeral dihapus segera dalam blok `Drop`/cleanup bahkan ketika terjadi panic atau timeout.
   - *Alasan:* Menjaga RSS worker di bawah 1 GB dan mencegah kebocoran disk pada 40 GB NVMe VPS.
3. **Deteksi Hardcoded Secrets & Masking via `SecretRedactionService`:**
   - *Keputusan:* Saat pemindai teks statis mendeteksi pola kunci API (AWS, GCP, Gemini, GitHub, Slack, JWT, private key PEM, URI database berkredensial, atau high-entropy assignment), nilai rahasia asli **wajib** disensor dengan `SecretRedactionService` menjadi bukti terpotong/tersamar sebelum masuk ke tabel `findings` maupun tersedia bagi AI Copilot v1.
   - *Alasan:* Kepatuhan mutlak UU PDP dan mencegah penyebaran ulang kredensial klien dari tabel temuan.
4. **Immediate Auto-Purge R2 + Failsafe Lifecycle 24 Jam:**
   - *Keputusan:* Di akhir fase analisis (`completed` maupun `failed` permanen), worker langsung mengirim S3 `DeleteObject` ke Cloudflare R2 melalui adapter `R2ObjectClient` (yang juga memiliki implementasi mock untuk unit/integration testing) dan mencatat timestamp `purged_at` + audit log `mobile_scan.binary_purged`.
   - *Alasan:* Meminimalkan biaya R2 dan memenuhi jaminan privasi klien bahwa biner aplikasi tidak disimpan setelah audit selesai.

## Risks / Trade-offs

- **[Risiko] File `.ipa` terenkripsi FairPlay DRM dari App Store publik tidak memiliki teks cleartext:**
  - *Mitigasi:* Analyzer melaporkan status terstruktur bila `.ipa` ber-enkripsi atau tanpa `Info.plist` terbaca (`Info` finding yang menyarankan upload build developer/Ad-Hoc unencrypted) tanpa mengalami crash parser.
- **[Risiko] Kegagalan sementara panggilan `DeleteObject` ke Cloudflare R2:**
  - *Mitigasi:* Worker melakukan retry terbatas untuk `DeleteObject` dan mencatat flag bila purge tertunda sehingga R2 Bucket Lifecycle Policy (auto-delete 24 jam untuk prefix `*/mobile-scans/*`) tetap menjamin penghapusan permanen.
