# Design

## Context

VPS Bootstrap menjalankan Control Plane Rust (`kawalops-backend.service`, `MemoryMax=256M`), PostgreSQL 16 lokal (`shared_buffers=512MB`, ~800 MB–1 GB RAM), dan Nginx native (`frontend/dist`) di atas total fisik 4 GB RAM + 4 GB Swap. Menjalankan pemindai Web/Network/API secara paralel atau menggunakan banyak container akan memicu *Out-of-Memory* (OOM). Oleh karena itu, sesuai **Owner Override Native Bare-Metal Linux**, Change `07` mengisolasi worker pemindaian secara serial (`concurrency = 1`) memakai Linux cgroups v2 (`systemd-run`) dengan batas keras memori dan waktu.

## Goals / Non-Goals

**Goals:**
- Menjamin eksekusi scanner hanya berjalan pada aset dengan bukti kepemilikan terverifikasi dan target IP non-privat (anti-abuse & anti-SSRF).
- Menjaga pemakaian RAM puncak tetap <= ~2,5 GB dengan `concurrency = 1`, `MemoryMax=1G`, `CPUQuota=200%`, serta pembersihan sumber daya otomatis dan wall-clock timeout agar antrean serial tidak pernah macet.
- Menghasilkan pelacakan progres multi-stage yang akurat (`queued`, `verifying`, `preparing`, `scanning`, `correlating`, `completed`, `failed`) untuk dibaca klien pada Change `10`.
- Memadukan visibilitas luar dan dalam melalui `CorrelationEngineService`.

**Non-Goals:**
- Tidak menggunakan Docker, container daemon, atau headless Chromium berat yang berjalan permanen di latar belakang.
- Tidak menyediakan modul brute-force password, DoS stress-test, atau eksploitasi destruktif.

## Decisions

1. **Antrean Serial `FOR UPDATE SKIP LOCKED` + Isolasi Native `systemd-run`:**
   - *Keputusan:* Job pemindaian memakai tabel `jobs` (`queue_name = 'scanner'`, indeks unik `idx_jobs_single_active_scanner` memastikan hanya 1 job `running` pada satu waktu). Saat worker mengambil job, worker memanggil subproses scanner terbatas (mis. `kawalops-scanner-runner` terpisah yang dijalankan via `systemd-run --scope --quiet -p MemoryMax=1G -p CPUQuota=200%`) dengan timeout eksekusi keras (mis. maks. 600 detik per scan) dan watchdog reaper untuk job yang menggantung.
   - *Alasan:* Mematuhi larangan mutlak tanpa Docker sekaligus memberi isolasi OOM tingkat kernel Linux cgroups sehingga lonjakan memori parser OpenAPI atau perayap HTTP hanya membatasi cgroup worker tanpa mengganggu `kawalops-backend.service` maupun PostgreSQL 16.
2. **Proteksi Anti-SSRF Pada Tahap Registrasi, Verifikasi, & Pra-Socket (*DNS Rebinding Defense*):**
   - *Keputusan:* `SsrfGuardService` memblokir seluruh loopback (`127.0.0.0/8`, `::1`), RFC1918 privat (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), multicast, dan IPv6 ULA (`fc00::/7`). Setiap koneksi keluar HTTP/TCP/TLS menggunakan IP tervalidasi hasil resolusi tunggal dan menonaktifkan follow-redirect menuju host yang gagal lolos `SsrfGuardService`.
   - *Alasan:* Mencegah penyerang menyalahgunakan scanner untuk memindai `127.0.0.1:5432` (PostgreSQL), `127.0.0.1:8080` (Control Plane), maupun endpoint metadata cloud VPS.
3. **Verifikasi Kepemilikan Tiga Jalur & Pengurutan Prioritas Paket:**
   - *Keputusan:* Aset eksternal hanya berstatus `verified` jika lulus pengecekan token acak kriptografis melalui: (a) TXT record pada `_kawalops-verify.<domain>`, (b) HTTP GET `/.well-known/kawalops-verify.txt` melewati `SsrfGuardService`, atau (c) pencocokan otomatis terhadap server asset dalam tenant yang sama yang memiliki `kawalops-agent` berstatus `active`. Antrean `jobs` membaca bobot prioritas paket (`Ultra`/`Pro` > `Plus`/`Standar` > `Lite` > `Trial`) melalui kolom `available_at`/prioritas agar tenant berbayar tidak terblokir antrean Trial.
   - *Alasan:* Menjaga legalitas pemindaian eksternal (PRD Bagian 6 & 11) serta SLA antrean tier paket (PRD Bagian 10.1 & Open Question #7).
4. **Korelasi Eksternal-Internal & Skema API dari Cloudflare R2:**
   - *Keputusan:* Skema OpenAPI 3/Swagger atau Postman Collection diunggah klien via Direct Presigned URL ke bucket privat R2 (`tenant_id/schemas/`) untuk meminimalkan beban disk VPS; worker mengunduh skema ke memori terbatas (batas maks. 5 MB JSON/YAML), menjalankan pemeriksaan non-destruktif (TLS cipher/expiry, HTTP security headers, DNS SPF/DKIM/DMARC, identifikasi port umum terukur, miskonfigurasi CORS/JWT, eksposur sensitif/SSRF/injection probe aman dengan rate limit ketat), lalu `CorrelationEngineService` mencocokkan temuan dengan tabel `sbom_snapshots` & layanan agent terbaru milik aset/host terkait untuk menyetel `contextual_risk_score`.

## Risks / Trade-offs

- **[Risiko] Headless browser/SPA crawler melebihi anggaran memori 1 GB di VPS:**
  - *Mitigasi:* Mesin perayap default memakai HTTP/DOM parser Rust ringan; jika SPA JS crawling diaktifkan pada host yang memiliki cukup resource, proses dibatasi ketat dalam cgroup `MemoryMax=1G` dengan batas kedalaman crawl dan timeout per halaman serta dimatikan segera setelah tahap crawling selesai.
- **[Risiko] Konflik penjadwalan pada `idx_jobs_single_active_scanner` bersama Change `08` (Mobile Static Scan):**
  - *Mitigasi:* Kedua Change (`07` dan `08`) berbagi `queue_name = 'scanner'` (`concurrency = 1`) sehingga total scan aktif lintas seluruh modul tidak pernah melebihi 1 worker dan anggaran puncak ~2,5 GB RAM VPS tetap terjaga.
