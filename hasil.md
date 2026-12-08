# Hasil eksperimen migrasi tanda tangan atestasi

Pengujian lokal pada 8 Desember 2026 berhasil memverifikasi tanda tangan dari ketiga algoritme pascakuantum. Untuk setiap algoritme, seluruh pesan asli diterima. Setiap percobaan dengan pesan yang diubah, tanda tangan yang diubah, atau kunci publik yang salah ditolak.

| Algoritme | Tanda tangan sah diterima | Percobaan ditolak per jenis perubahan | Ukuran tanda tangan |
|---|---:|---:|---:|
| ML-DSA-44 | 50/50 | 50/50 | 2.420 byte |
| SLH-DSA-SHA2-128s | 20/20 | 20/20 | 7.856 byte |
| SLH-DSA-SHA2-128f | 50/50 | 50/50 | 17.088 byte |

Uji interoperabilitas ML-DSA-44 juga lulus dua arah. Tanda tangan dari libcrypto dapat diverifikasi oleh pustaka Python `cryptography`, dan sebaliknya.

## Lingkungan dan metode

Eksperimen memakai atestasi sintetis dengan seed 20261122 pada macOS ARM64, Python 3.13.18, cryptography 50.0.1, OpenSSL 4.0.2 untuk ECDSA dan ML-DSA, serta libcrypto 3.6.4 untuk SLH-DSA. Benchmark berjalan dari salinan sementara dengan cache kosong. Penyesuaian macOS mencakup jalur libcrypto, pembacaan metadata mesin, dan deklarasi argumen variadik OpenSSL untuk pembuatan kunci EC pada ARM64. Jumlah sampel dan putaran mengikuti konfigurasi proyek.

Analisis dan pembuatan empat grafik juga berhasil dijalankan secara terpisah menggunakan data Linux bawaan proyek.

## Pengukuran lokal

Delapan eksperimen selesai dalam total 76,0 menit. Analisis data lokal menghasilkan tabel turunan dan empat grafik.

Median waktu operasi kriptografi untuk pesan berukuran sedang (E1) dan rata-rata ukuran paket JSON dengan header terlindungi (E5) adalah sebagai berikut.

| Algoritme | Tanda tangan (µs) | Verifikasi (µs) | Paket JSON (byte) |
|---|---:|---:|---:|
| ECDSA-P256 | 18,5 | 41,3 | 2.030 |
| ML-DSA-44 | 1.573,9 | 356,6 | 5.160 |
| SLH-DSA-SHA2-128s | 130.980,1 | 132,5 | 12.413 |
| SLH-DSA-SHA2-128f | 6.279,4 | 381,0 | 24.726 |

**Penerbitan dan verifikasi (E2).** ECDSA-P256 memerlukan 3,8 detik untuk menerbitkan 100.000 atestasi dan 5,0 detik untuk memverifikasinya. ML-DSA-44 memerlukan 222,6 detik untuk menerbitkan 100.000 atestasi dan 38,5 detik untuk memverifikasinya. Angka merupakan rata-rata lima putaran.

**Beban campuran (E3).** Dengan komposisi 50% ECDSA dan 50% ML-DSA-44, laju verifikasi mencapai 4.748 atestasi/detik. Dalam rangkaian yang sama, laju pada 100% ECDSA adalah 20.333 dan pada 100% ML-DSA-44 adalah 2.670 atestasi/detik.

**Migrasi arsip (E4).** Menambahkan bukti ML-DSA-44 ke 100.000 atestasi ECDSA memerlukan rata-rata 253,2 detik. Ukuran arsip JSON bertambah dari 196,0 MB menjadi 544,0 MB (2,78 kali ukuran awal).

**Penyimpanan per batch.** Untuk batch berisi 1.000 atestasi dengan ML-DSA-44, kebutuhan JSON rata-rata per item, termasuk bagian proporsional dari catatan batch, adalah 2.313 byte dengan pohon Merkle dan 1.888 byte dengan rantai hash.

**Integritas saat transisi (E6).** Setelah bukti pascakuantum dihapus, kebijakan yang menerima satu tanda tangan sah masih menerima 500/500 paket. Kebijakan yang mewajibkan tanda tangan pascakuantum menerima 0/500. Hasil ini menunjukkan dampak pilihan kebijakan verifikasi selama arsip memuat dua jenis tanda tangan.

**Pemrosesan paralel.** Peralihan dari satu ke dua proses pekerja meningkatkan laju migrasi sebesar faktor 1,50 dan laju verifikasi sebesar faktor 1,26.
