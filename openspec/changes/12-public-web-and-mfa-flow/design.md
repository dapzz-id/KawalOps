# Design

## Context

`AuthenticatedWorkspace` saat ini menampilkan halaman autentikasi bagi seluruh pengunjung tanpa token. `AuthPage` otomatis memulai aktivasi setelah registrasi dan juga menawarkan setup pada tantangan login. Backend sudah melindungi faktor aktif dari penggantian, tetapi memakai tantangan tanpa MFA yang sama pada kedua jalur. Flutter juga memakai endpoint aktivasi yang sama.

## Goals / Non-Goals

- Gunakan komposisi berbeda untuk pengenalan produk, alur akun, dan pemantauan operasional.
- Letakkan keputusan izin aktivasi di server dan pertahankan pembatasan sesi, RBAC, audit, dan masa berlaku token. Fitur produk yang ditampilkan berasal dari implementasi yang sudah tersedia.

## Decisions

1. **Landing page.** Gunakan latar terang `#F3F6FA`, teks navy `#12253D`, panel pratinjau `#10283F`, aksen biru `#1555A6`, dan hijau status `#14745A`. Pakai satu keluarga sans yang mudah dibaca. Bagian pertama memadukan judul manfaat, tombol akses akun, dan pratinjau dasbor berlabel **Contoh tampilan**. Di bawahnya tampilkan empat bagian fitur dengan judul dan contoh kerja singkat, diikuti panduan tiga tahap dari pemantauan hingga tindak lanjut serta footer dengan akses akun. Pada ponsel, judul dan tombol tampil sebelum pratinjau.
2. **Demo dan akses masuk.** Jadikan pratinjau sebagai pusat halaman dengan tab yang dapat dioperasikan lewat sentuhan atau keyboard. Pengunjung bisa meninjau status server, mensimulasikan penanganan temuan, dan mengganti kerangka laporan menggunakan data contoh lokal. Jelaskan cara memulai dan jawab pertanyaan tentang agen, verifikasi aset, dan akses laporan. Landing page memakai `/`, formulir memakai `/masuk` dan `/daftar`, dan ringkasan terautentikasi memakai `/dashboard`. Pada desktop, layar akun memakai panel merek di samping formulir. Pada ponsel, formulir tampil dalam satu kolom. Dasbor menampilkan status ringkas, daftar temuan prioritas, dan panel kesehatan server. Pertahankan rute operasional dan batasi tujuan kembali setelah login ke rute internal yang aman.
3. **Pemisahan MFA.** UI memakai tujuan tantangan dari server untuk menentukan tampilan. Backend memeriksa tujuan itu saat menerima permintaan aktivasi dan mengikatnya ke sesi, pengguna, dan masa berlaku. Tantangan login hanya memverifikasi faktor yang sudah aktif. Gunakan otorisasi aktivasi dari registrasi yang masih berlangsung atau penyiapan ulang yang sah. Token lama tanpa tujuan harus tetap kompatibel untuk verifikasi faktor aktif selama masa transisi, sambil ditolak untuk aktivasi.
4. **Kompatibilitas klien.** Periksa login, verifikasi, dan alur penyiapan ulang pada Flutter karena backend dipakai bersama. Pertahankan format respons yang dibaca klien lama sejauh memungkinkan dan rencanakan urutan rilis yang menjaga login akun dengan faktor aktif.

```text
Publik       [KawalOps      Fitur       Masuk]
             [Judul + tindakan] [Pratinjau dasbor]
             [Kesehatan server] [Temuan dan pemindaian] [Laporan]
             [Cara kerja]

Akun         [Identitas KawalOps] [Formulir sesuai tahap]

Dasbor       [Menu] [Ringkasan organisasi dan status]
                    [Temuan prioritas] [Kesehatan server]
                    [Rincian operasional]
```

## Risks / Trade-offs

- Pengguna yang keluar sebelum menyelesaikan aktivasi atau kehilangan faktor dapat kehilangan jalur masuk bila alur penyiapan ulang belum tersedia. Selesaikan rancangan pemulihan dan uji dari awal sampai sesi terbuka sebelum mengaktifkan penolakan baru di produksi.
- Pratinjau publik dapat disalahartikan sebagai status real-time. Labeli data contoh dan sajikan sebagai bagian dari halaman statis.

## Keputusan pemulihan MFA

- Project Owner menyetujui tautan sekali pakai ke email akun untuk melanjutkan registrasi yang terputus atau setelah reset MFA yang sah. Setelah kata sandi diverifikasi untuk akun tanpa faktor aktif, pengguna dapat meminta tautan ke alamat yang tersimpan. Server menukar tautan yang masih berlaku dengan tantangan aktivasi dan mencabut tautan secara atomik. Gunakan kanal email transaksional dan penyimpanan sesi yang ada.
