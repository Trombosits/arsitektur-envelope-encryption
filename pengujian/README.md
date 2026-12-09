# Pengujian Proposal

Suite pengujian untuk proposal *Implementasi Arsitektur Kriptografi Fail-Safe Berbasis
Envelope Encryption dan In-Memory Chunked-Streaming*. Seluruh skrip memakai berkas dummy
yang sudah ada di `../Dummy_File` (5MB, 10MB, 50MB, 100MB, 500MB, 1GB) dan tidak mengubah
aplikasi (`dummy_web.py`, `kms.py`).

## Pemetaan ke proposal

| Variabel / Tahap | Skrip | Keluaran |
|---|---|---|
| X1 ukuran berkas, X2 arsitektur → Y1 peak memory, Y2 latensi, Y3 throughput | `benchmark_arsitektur.py` | `raw.csv`, `ringkasan.csv`, `meta.json` |
| Validitas integritas SHA-256 + residu plaintext per iterasi | `benchmark_arsitektur.py` | kolom `integritas`, `residu_plaintext` |
| Reliabilitas 30 iterasi (CV < 5%) | `benchmark_arsitektur.py` | kolom `CV` |
| Korelasi Pearson X1 → Y1/Y2/Y3 | `analisis_data.py` | `korelasi.json`, tabel di `laporan.html` |
| Y4 status zero-footprint (residu plaintext di disk) | `uji_zero_footprint.py` | `hasil_zero_footprint.json` |
| Y5 status isolasi kunci (KEK tidak ada di server web) | `uji_isolasi_kunci.py` | `hasil_isolasi_kunci.json` |
| Rancangan analisis data deskriptif (tabel + grafik) | `analisis_data.py` | `laporan.html`, `ringkasan.md` |

## Prasyarat

- Python 3.10+ dengan `flask`, `cryptography`, `requests` (sudah dipakai aplikasi).
- Berkas dummy di `/home/agoy/Desktop/Metopen/Dummy_File` (atau arahkan `--dummy-dir`).
- Linux: pengujian Y5 membaca `/proc/<pid>/mem` (ptrace). Jalankan sebagai pemilik proses;
  `kernel.yama.ptrace_scope=0` atau proses anak dari penguji sudah cukup.

## 1. Benchmark performa (Y1–Y3)

Ada dua mode:

- **Sintetis (default)** — replika pipeline kripto di worker terpisah. Isolasi variabel X2
  bersih, tanpa noise framework HTTP. Cocok untuk perbandingan arsitektur.
- **End-to-end (`--end-to-end`)** — benar-benar memanggil `/upload` + `/download` milik
  `dummy_web.py` (usulan) dan `dummy_web_konvensional.py` (konvensional) lewat HTTP. KMS
  dinyalakan otomatis; server web restart per iterasi agar VmHWM bersih. Peak memory dibaca
  dari `VmHWM` proses web.

Uji cepat:

```bash
python3 pengujian/benchmark_arsitektur.py --sizes 5 10 --iterations 2 --warmup 0
python3 pengujian/benchmark_arsitektur.py --end-to-end --sizes 5 10 --iterations 2 --warmup 0
```

Sesuai proposal (5 ukuran x 30 iterasi):

```bash
python3 pengujian/benchmark_arsitektur.py --iterations 30 --warmup 1
python3 pengujian/benchmark_arsitektur.py --end-to-end --iterations 30 --warmup 1
```

Catatan mode end-to-end: mengukur perjalanan penuh termasuk HTTP/Flask, sehingga angka
absolut lebih besar dari mode sintetis; `peak_memori_mb` adalah RSS puncak proses server
(termasuk baseline Flask), dan `delta_memori_mb` adalah kenaikan di atas baseline.
Server restart per iterasi, jadi biayanya lebih tinggi. Berkas dikirim sebagai body mentah
(`application/octet-stream` + header `X-Filename`), bukan `multipart/form-data`.

Opsi penting:

- `--end-to-end` — ukur aplikasi asli via HTTP (KMS otomatis, tak bisa digabung `--kms-url`).
- `--sizes 10 50 100 500 1024` — default mengikuti ukuran yang tersedia.
- `--chunk-kb 64` — ukuran chunk (default sama dengan aplikasi).
- `--rlimit-mb auto` — batas virtual memory worker. Default `auto` membuat OOM tercatat
  sebagai status `oom` (aman untuk mesin dengan RAM terbatas). `--rlimit-mb 0` mematikan
  batas dan **berisiko** memicu OOM killer sistem pada berkas besar.
- `--kms-url http://127.0.0.1:5001` — pakai KMS HTTP sungguhan. Tanpa opsi ini, envelope
  encryption disimulasikan dengan KEK lokal di dalam worker (perbandingan X2 tetap adil
  karena kedua skenario memakai skema kunci yang sama).

Setiap iterasi dijalankan pada proses terpisah, sehingga `peak_rss_mb` tidak tercemar
iterasi sebelumnya. Plaintext hasil dekripsi tidak pernah ditulis ke disk; hanya digest
SHA-256 yang dihitung. Setelah worker selesai, direktori kerja iterasi (yang berisi
ciphertext) dipindai untuk mencari residu plaintext sebelum dihapus.

Kolom yang dihasilkan per iterasi (`raw.csv`): `latensi_enkripsi_s`, `latensi_dekripsi_s`,
`latensi_total_s`, `peak_memori_mb`, `delta_memori_mb`, `throughput_mbps`,
`throughput_enkripsi_mbps`, `throughput_dekripsi_mbps`, `ukuran_plaintext_byte`,
`ukuran_ciphertext_byte`, `integritas`, `residu_plaintext`. Throughput dihitung dari ukuran
plaintext aktual (byte), bukan ukuran nominal.

## 2. Uji zero-footprint (Y4)

```bash
python3 pengujian/uji_zero_footprint.py --size 100
python3 pengujian/uji_zero_footprint.py --size 100 --iterations 3
python3 pengujian/uji_zero_footprint.py --size 100 --app-module dummy_web_konvensional
```

Cara kerja: KMS dan aplikasi web dijalankan dengan `TMPDIR`, `UPLOAD_FOLDER`, dan
`DATABASE_FILE` terisolasi, lalu berkas diunggah lewat HTTP. Selama unggahan, penguji
memantau direktori TMPDIR dan `/proc/<pid>/fd` setiap 20 ms, termasuk temp file yang sudah
*unlinked* tetapi masih terbuka, lalu mencocokkannya dengan sidik jari plaintext.

`y4_zero_footprint = 1` hanya jika tidak ada plaintext yang pernah menyentuh disk dan tidak
ada residu tersisa. `--simpan-artefak` mempertahankan ciphertext hasil unggahan.

## 3. Uji isolasi kunci (Y5)

```bash
python3 pengujian/uji_isolasi_kunci.py --size 10
python3 pengujian/uji_isolasi_kunci.py --size 10 --iterations 3
python3 pengujian/uji_isolasi_kunci.py --size 10 --app-module dummy_web_konvensional
```

Kedua uji end-to-end menerima `--app-module` (`dummy_web` default, atau
`dummy_web_konvensional`) sehingga arsitektur non-streaming dapat diuji dengan protokol yang
sama.

Langkah: unggah berkas → pindai memori proses web (KEK harus absen, nama berkas dipakai
sebagai kontrol positif) → pindai memori KMS (KEK harus ada) → pindai disk (KEK harus
absen) → matikan KMS dan jalankan ulang dengan KEK berbeda; unduhan harus gagal.

## 4. Analisis data dan grafik

```bash
python3 pengujian/analisis_data.py hasil_pengujian/benchmark/<run_id>
```

Menghasilkan `laporan.html` (tabel komparatif + tabel korelasi Pearson + grafik batang peak
memory + grafik garis latensi enkripsi/dekripsi/total dan throughput enkripsi/dekripsi, tanpa
dependensi tambahan), `ringkasan.md`, dan `korelasi.json`.

Korelasi Pearson dihitung antara ukuran berkas (X1) dan nilai rata-rata tiap metrik (Y),
memakai mean per ukuran agar tidak terjadi pseudo-replikasi (n = jumlah ukuran berkas).
Untuk n kecil (mis. 2 ukuran) p-value tidak bermakna; gunakan minimal 5 ukuran.

## Membaca hasil

- `usulan` = In-Memory Chunked-Streaming + Envelope Encryption.
- `konvensional` = In-Memory Buffering (memuat seluruh berkas ke RAM).
- Status `ERROR` dengan flag `OOM` pada skenario konvensional menandakan batas kegagalan
  arsitektur tersebut, bukan kegagalan alat ukur.
- Reliabilitas: CV latensi/peak memory harus ≤ 5% sesuai bagian 3.2.6.2 proposal. Dengan
  2 iterasi CV mudah melewati ambang; gunakan 30 iterasi untuk klaim reliabilitas.
- Integritas: `integritas_lulus/n_ok` harus penuh (SHA-256 berkas asli = hasil dekripsi).

## Catatan metodologis

1. **Y4 kini bernilai 1.** Aplikasi menerima berkas sebagai body mentah dan membacanya lewat
   `request.stream`, sehingga parser multipart Werkzeug (yang men-spool plaintext >500 KB ke
   `SpooledTemporaryFile` di disk) tidak pernah aktif. Pengujian memverifikasi ini secara
   forensik: pemantauan `/proc/<pid>/fd` dan TMPDIR tidak menemukan sidik jari plaintext.
2. **Benchmark bersifat terkontrol, bukan end-to-end.** Kedua skenario dijalankan sebagai
   proses terpisah dengan skema kunci identik agar perbedaan murni berasal dari cara
   pemrosesan (X2). Overhead framework web diukur terpisah pada uji Y4/Y5.
3. **Y5 memakai KEK uji yang diketahui.** Nilai KEK diberikan ke proses KMS lewat
   `TEST_KEK_HEX` saat pengujian agar keberadaannya bisa diverifikasi; aplikasi
   `kms.py` tetap membuat KEK acak pada pemakaian normal.
4. **KMS mewajibkan token.** `kms.py` menolak start bila `KMS_TOKEN` < 32 karakter, dan
   semua endpoint kecuali `/kms/health` membalas 401 tanpa bearer token yang sah.
   Harness pengujian membuat token acak per run dan meneruskannya ke KMS serta web server.
5. **Kebutuhan disk.** Skenario 1 GB menulis ciphertext ~1 GB per iterasi (dihapus setelah
   iterasi). Pastikan ruang disk cukup; uji Y4 menyimpan ciphertext hanya bila
   `--simpan-artefak` diberikan.
