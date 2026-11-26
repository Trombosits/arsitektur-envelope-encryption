# Pengujian Proposal

Suite pengujian untuk proposal *Implementasi Arsitektur Kriptografi Fail-Safe Berbasis
Envelope Encryption dan In-Memory Chunked-Streaming*. Seluruh skrip memakai berkas dummy
yang sudah ada di `../Dummy_File` (5MB, 10MB, 50MB, 100MB, 500MB, 1GB) dan tidak mengubah
aplikasi (`dummy_web.py`, `kms.py`).

## Pemetaan ke proposal

| Variabel / Tahap | Skrip | Keluaran |
|---|---|---|
| X1 ukuran berkas, X2 arsitektur → Y1 peak memory, Y2 latensi, Y3 throughput | `benchmark_arsitektur.py` | `raw.csv`, `ringkasan.csv`, `meta.json` |
| Validitas integritas SHA-256 + reliabilitas 30 iterasi (CV < 5%) | `benchmark_arsitektur.py` | kolom `integritas`, `CV` |
| Y4 status zero-footprint (residu plaintext di disk) | `uji_zero_footprint.py` | `hasil_zero_footprint.json` |
| Y5 status isolasi kunci (KEK tidak ada di server web) | `uji_isolasi_kunci.py` | `hasil_isolasi_kunci.json` |
| Rancangan analisis data deskriptif (tabel + grafik) | `analisis_data.py` | `laporan.html`, `ringkasan.md` |

## Prasyarat

- Python 3.10+ dengan `flask`, `cryptography`, `requests` (sudah dipakai aplikasi).
- Berkas dummy di `/home/agoy/Desktop/Metopen/Dummy_File` (atau arahkan `--dummy-dir`).
- Linux: pengujian Y5 membaca `/proc/<pid>/mem` (ptrace). Jalankan sebagai pemilik proses;
  `kernel.yama.ptrace_scope=0` atau proses anak dari penguji sudah cukup.

## 1. Benchmark performa (Y1–Y3)

Uji cepat:

```bash
python3 pengujian/benchmark_arsitektur.py --sizes 5 10 --iterations 2 --warmup 0
```

Sesuai proposal (5 ukuran x 30 iterasi):

```bash
python3 pengujian/benchmark_arsitektur.py --iterations 30 --warmup 1
```

Opsi penting:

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
SHA-256 yang dihitung.

## 2. Uji zero-footprint (Y4)

```bash
python3 pengujian/uji_zero_footprint.py --size 100
python3 pengujian/uji_zero_footprint.py --size 100 --iterations 3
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
```

Langkah: unggah berkas → pindai memori proses web (KEK harus absen, nama berkas dipakai
sebagai kontrol positif) → pindai memori KMS (KEK harus ada) → pindai disk (KEK harus
absen) → matikan KMS dan jalankan ulang dengan KEK berbeda; unduhan harus gagal.

## 4. Analisis data dan grafik

```bash
python3 pengujian/analisis_data.py hasil_pengujian/benchmark/<run_id>
```

Menghasilkan `laporan.html` (tabel komparatif + grafik batang peak memory + grafik garis
latensi dan throughput, tanpa dependensi tambahan) serta `ringkasan.md`.

## Membaca hasil

- `usulan` = In-Memory Chunked-Streaming + Envelope Encryption.
- `konvensional` = In-Memory Buffering (memuat seluruh berkas ke RAM).
- Status `ERROR` dengan flag `OOM` pada skenario konvensional menandakan batas kegagalan
  arsitektur tersebut, bukan kegagalan alat ukur.
- Reliabilitas: CV latensi/peak memory harus ≤ 5% sesuai bagian 3.2.6.2 proposal. Dengan
  2 iterasi CV mudah melewati ambang; gunakan 30 iterasi untuk klaim reliabilitas.
- Integritas: `integritas_lulus/n_ok` harus penuh (SHA-256 berkas asli = hasil dekripsi).

## Catatan metodologis

1. **Y4 pada aplikasi saat ini berpotensi bernilai 0.** Werkzeug men-spool bagian multipart
   ke `SpooledTemporaryFile` (ambang 500 KB) sebelum view membaca `file.stream`. Untuk
   berkas ≥ 1 MB, plaintext memang transit di disk (sebagai temp file yang langsung
   di-unlink). Pengujian ini membuktikannya secara forensik, bukan mengasumsikannya.
2. **Benchmark bersifat terkontrol, bukan end-to-end.** Kedua skenario dijalankan sebagai
   proses terpisah dengan skema kunci identik agar perbedaan murni berasal dari cara
   pemrosesan (X2). Overhead framework web diukur terpisah pada uji Y4/Y5.
3. **Y5 memakai KEK uji yang diketahui.** Nilai KEK diberikan ke proses KMS lewat
   `TEST_KEK_HEX` saat pengujian agar keberadaannya bisa diverifikasi; aplikasi
   `kms.py` tidak diubah dan tetap membuat KEK acak pada pemakaian normal.
4. **Kebutuhan disk.** Skenario 1 GB menulis ciphertext ~1 GB per iterasi (dihapus setelah
   iterasi). Pastikan ruang disk cukup; uji Y4 menyimpan ciphertext hanya bila
   `--simpan-artefak` diberikan.
