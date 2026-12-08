# Design

## Context

`AppLayout` menangani navigasi berbasis izin, organisasi aktif, dan tema. `UiPrimitives` dan `index.css` menyediakan pola visual bersama, sementara halaman memiliki kelas Tailwind masing-masing. Perubahan melintasi layout, halaman, dan komponen bersama, termasuk dialog yang mengendalikan tindakan sensitif.

## Goals / Non-Goals

- Gunakan token tema dan komponen bersama untuk menerapkan kriteria aksesibilitas secara konsisten.
- Pertahankan pemanggil API, cache dan mutasi TanStack Query, serta guard autentikasi, izin, dan konfirmasi server yang saat ini digunakan.

## Decisions

1. Gunakan palet dasar putih `#FFFFFF`, kanvas terang `#F3F6FA`, tinta `#13243A`, permukaan gelap `#162235`, aksen terang `#07599D`, dan aksen gelap `#8BD0FF`. Beri status warna semantik dan label teks. Gunakan font sistem yang tersedia lokal, 1 rem untuk isi utama, dan angka tabular pada metrik. Font unduhan dipertimbangkan, tetapi font sistem menjaga keterbacaan tanpa permintaan jaringan tambahan.
2. Gunakan sidebar berlabel pada desktop dan menu yang bisa dibuka lewat tombol berlabel pada layar sempit. Letakkan identitas organisasi dan judul halaman di atas konten. Susun ringkasan kesehatan server dan temuan terbuka sebagai bagian pertama dashboard, dengan detail operasional di bawahnya. Menu bawah dipertimbangkan, tetapi daftar modul saat ini terlalu panjang untuk ditampung dengan label yang terbaca.
3. Gunakan susunan satu kolom pada layar sempit dan susunan lebih lebar bila konten muat. Pertahankan header dan kolom tabel dengan gulir lokal. Kartu per baris dipertimbangkan, tetapi tabel memudahkan perbandingan data bagi operator. Gunakan area gulir di isi dialog agar tindakan utama tetap terjangkau pada layar kecil.
4. Gunakan bahasa Indonesia untuk navigasi, judul, dan arahan tindakan. Pertahankan istilah teknis seperti CVE, MFA, dan DNS TXT, dengan penjelasan ringkas ketika diperlukan. Nilai status dari API tetap memakai pemetaan tampilan yang terpisah dari payload.

```text
Desktop  [Organisasi dan menu] [Judul halaman     Ruang kerja]
                             [Kesehatan server  Temuan terbuka]
                             [Rincian dan tindakan operasional]

Ponsel   [Buka menu    Organisasi]
         [Judul halaman]
         [Kesehatan server]
         [Temuan terbuka]
         [Rincian dan tindakan]
```

## Risks / Trade-offs

- Label yang lebih panjang dapat membuat kontrol dan toolbar meluber. Uji nama organisasi, judul temuan, dan ID teknis yang panjang.
- Perubahan posisi dialog dapat mengganggu fokus dan konfirmasi. Periksa fokus saat membuka dan menutup dialog serta kondisi tombol ketika permintaan sedang berjalan.
- Status dan teks sekunder dapat kehilangan kontras ketika tema berubah. Ukur pasangan warna pada kedua tema.

## Migration Plan

Validasi hasil Vite secara lokal. Saat rilis terpisah disetujui, gunakan proses distribusi aset statis yang ada. Bundel statis sebelumnya dapat dipulihkan bila terjadi regresi.
