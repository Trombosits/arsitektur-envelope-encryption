# Laporan Benchmark Arsitektur Enkripsi

- Waktu: 2026-12-03 01:02:52
- Ukuran: 10 MB, 50 MB, 100 MB, 500 MB, 1 GB
- Iterasi: 30 (+ 1 warm-up)
- Ambang CV: 5%

## Tabel Komparatif

| Skenario | Ukuran | n | Latensi enc (s) | Latensi dec (s) | Latensi total (s) | CV% | Peak (MB) | CV% | Thpt enc (MB/s) | Thpt dec (MB/s) | Integritas | Residu | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| In-Memory Buffering | 10 MB | 30 | 0.092 | 0.067 | 0.160 | 8.16 | 78.5 | 0.20 | 109.0 | 150.4 | 30/30 | 0 | CV>5% |
| Chunked-Streaming + Envelope | 10 MB | 30 | 0.078 | 0.047 | 0.126 | 36.72 | 49.8 | 0.12 | 146.6 | 213.8 | 30/30 | 0 | CV>5% |
| In-Memory Buffering | 50 MB | 30 | 0.412 | 0.298 | 0.710 | 1.62 | 213.9 | 0.07 | 121.3 | 167.8 | 30/30 | 0 | OK |
| Chunked-Streaming + Envelope | 50 MB | 30 | 0.206 | 0.115 | 0.321 | 4.83 | 49.9 | 0.19 | 243.3 | 435.7 | 30/30 | 0 | OK |
| In-Memory Buffering | 100 MB | 30 | 0.803 | 0.583 | 1.386 | 1.69 | 363.9 | 0.04 | 124.6 | 171.6 | 30/30 | 0 | OK |
| Chunked-Streaming + Envelope | 100 MB | 30 | 0.376 | 0.190 | 0.566 | 2.12 | 49.8 | 0.22 | 266.0 | 527.0 | 30/30 | 0 | OK |
| In-Memory Buffering | 500 MB | 30 | 4.046 | 2.900 | 6.945 | 1.86 | 1563.8 | 0.01 | 123.7 | 172.6 | 30/30 | 0 | OK |
| Chunked-Streaming + Envelope | 500 MB | 30 | 1.816 | 0.790 | 2.606 | 1.63 | 49.8 | 0.12 | 275.4 | 633.1 | 30/30 | 0 | OK |
| In-Memory Buffering | 1 GB | 30 | 8.363 | 5.985 | 14.348 | 2.11 | 3063.7 | 0.00 | 119.7 | 167.2 | 30/30 | 0 | OK |
| Chunked-Streaming + Envelope | 1 GB | 30 | 3.841 | 1.561 | 5.402 | 1.63 | 49.9 | 0.13 | 260.4 | 642.0 | 30/30 | 0 | OK |

## Korelasi Pearson (X1 ukuran berkas -> Y)

| Skenario | Metrik | r | r^2 | p-value | n | Catatan |
|---|---|---|---|---|---|---|
| Chunked-Streaming + Envelope | Peak Memory Footprint (MB) | 0.5815 | 0.3382 | 0.3037 | 5 | - |
| Chunked-Streaming + Envelope | Latensi Enkripsi (detik) | 0.9998 | 0.9996 | 0.0000 | 5 | - |
| Chunked-Streaming + Envelope | Latensi Dekripsi (detik) | 1.0000 | 0.9999 | 0.0000 | 5 | - |
| Chunked-Streaming + Envelope | Latensi Total (detik) | 0.9999 | 0.9998 | 0.0000 | 5 | - |
| Chunked-Streaming + Envelope | Throughput Enkripsi (MB/s) | 0.4762 | 0.2268 | 0.4174 | 5 | - |
| Chunked-Streaming + Envelope | Throughput Dekripsi (MB/s) | 0.7398 | 0.5473 | 0.1529 | 5 | - |
| In-Memory Buffering | Peak Memory Footprint (MB) | 0.9999 | 0.9998 | 0.0000 | 5 | - |
| In-Memory Buffering | Latensi Enkripsi (detik) | 1.0000 | 1.0000 | 0.0000 | 5 | - |
| In-Memory Buffering | Latensi Dekripsi (detik) | 1.0000 | 1.0000 | 0.0000 | 5 | - |
| In-Memory Buffering | Latensi Total (detik) | 1.0000 | 1.0000 | 0.0000 | 5 | - |
| In-Memory Buffering | Throughput Enkripsi (MB/s) | 0.2301 | 0.0530 | 0.7096 | 5 | - |
| In-Memory Buffering | Throughput Dekripsi (MB/s) | 0.3298 | 0.1088 | 0.5878 | 5 | - |
