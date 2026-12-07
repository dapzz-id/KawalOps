# Design

## Context

Berdasarkan proyeksi unit economics PRD v1.9 Bagian 5.8, 6, 8.1, dan 10.2, AI Security Copilot harus menjaga biaya variabel rata-rata (*blended cost*) di kisaran ~Rp 30/query dan mengonsumsi **0 MB RAM tambahan untuk inferensi model** di VPS 4 GB, sekaligus mematuhi ketentuan privasi UU PDP dan pencegahan *prompt injection*.

## Goals / Non-Goals

**Goals:**
- Menyediakan pipeline dua lapis perlindungan privasi: (1) pemangkasan hanya field teknis kanonis (*allowlist field extraction*: CVE ID, CIS Rule ID, OS family/release, package name & version, directive name), diikuti (2) pemindaian regex + entropi deterministik (`SecretRedaction`) atas seluruh nilai string.
- Membangun skema caching kanonis di PostgreSQL 16 sehingga CVE/CIS umum yang muncul pada puluhan server pelanggan hanya memanggil LLM API satu kali.
- Membatasi konsumsi memori dan latensi melalui timeout HTTP ketat serta concurrency limiter ke External LLM API.

**Non-Goals:**
- Tidak menjalankan embedding model lokal (seperti ONNX/PyTorch vector model di RAM VPS) yang akan memakan ratusan MB RAM; pencocokan cache menggunakan normalisasi fingerprint kanonis + pencarian teks/vektor ringan di PostgreSQL tanpa runtime ML lokal.
- Tidak mengeksekusi Playbook remediasi pada `kawalops-agent` di Fase 1 MVP (hanya dapat menyertakan metadata referensi ID playbook baca-saja untuk kesiapan Fase 2).

## Decisions

1. **Allowlist Context Builder + Deterministic DLP Scrubber (`SecretRedaction`):**
   - *Keputusan:* Sebelum menyusun prompt, `CopilotService` hanya mengambil atribut teknis terstruktur dari temuan (tidak pernah memasukkan raw log penuh, nama organisasi, hostname internal, atau IP server), lalu melewatkan seluruh string melalui `SecretRedaction` (deteksi pola JWT, AWS/GCP/API keys, PEM blocks, URI berpassword, email, nomor telepon, dan token berentropi tinggi).
   - *Alasan:* Menjamin tidak ada PII atau rahasia bisnis yang bocor ke LLM maupun tersimpan di `copilot_semantic_cache`.
2. **Canonical Semantic Cache Key di PostgreSQL 16:**
   - *Keputusan:* Tabel `copilot_semantic_cache` bersifat global-read (hanya diisi dari input yang telah dinormalisasi murni ke atribut publik: `finding_kind`, `advisory_or_rule_id`, `os_distro_version`, `component_name`, `version_range`, `locale`), dilengkapi TTL kesegaran advisory.
   - *Alasan:* Memaksimalkan *cache hit ratio* lintas tenant untuk CVE populer tanpa risiko kebocoran data antar-tenant karena input cache sejak awal tidak pernah menerima atribut milik tenant.
3. **Strict Typed Deserialization & System Prompt Isolation:**
   - *Keputusan:* Mengirimkan data temuan di dalam delimiter data yang terpisah tegas dari instruksi sistem, meminta *structured JSON output* dari LLM API, dan memvalidasinya dengan `serde` + aturan panjang/karakter pada `CopilotGuidanceResponse`.
   - *Alasan:* Memastikan teks liar pada banner atau nama paket tidak dapat membajak struktur respons Copilot.

## Risks / Trade-offs

- **[Risiko] Gangguan latensi atau rate-limit dari penyedia External LLM API:**
  - *Mitigasi:* Terapkan batas waktu request (*timeout* terukur), *circuit breaker* ringan, dan penyajian deskripsi referensi CVE/CIS bawaan dari database lokal apabila layanan LLM eksternal sedang mengalami gangguan.
- **[Risiko] Pemilihan perhitungan kuota terhadap respons yang berasal dari cache:**
  - *Mitigasi:* Permintaan panduan baru untuk suatu temuan oleh tenant tetap dicatat secara transparan terhadap kuota paket bulanan tenant (namun pemuatan ulang tampilan panduan pada temuan yang sama di dalam tenant yang sama disajikan gratis dari relasi hasil temuan agar ramah pengguna).
