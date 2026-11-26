# Laporan Benchmark Arsitektur Enkripsi

- Waktu: 2026-11-25 13:14:02
- Ukuran: 10 MB, 50 MB, 100 MB, 500 MB, 1 GB
- Iterasi: 30 (+ 1 warm-up)
- Ambang CV: 5%

| Skenario | Ukuran | n | Latensi (s) | SD | CV% | Peak (MB) | SD | CV% | Throughput (MB/s) | Integritas | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|
| In-Memory Buffering | 10 MB | 30 | 0.093 | 0.003 | 2.85 | 63.8 | 0.13 | 0.20 | 107.4 | 30/30 | OK |
| Chunked-Streaming + Envelope | 10 MB | 30 | 0.049 | 0.001 | 2.35 | 35.4 | 0.00 | 0.00 | 206.0 | 30/30 | OK |
| In-Memory Buffering | 50 MB | 30 | 0.488 | 0.012 | 2.53 | 183.6 | 0.15 | 0.08 | 102.5 | 30/30 | OK |
| Chunked-Streaming + Envelope | 50 MB | 30 | 0.242 | 0.006 | 2.48 | 35.4 | 0.00 | 0.00 | 206.7 | 30/30 | OK |
| In-Memory Buffering | 100 MB | 30 | 1.013 | 0.040 | 3.96 | 333.5 | 0.16 | 0.05 | 98.9 | 30/30 | OK |
| Chunked-Streaming + Envelope | 100 MB | 30 | 0.495 | 0.027 | 5.40 | 35.4 | 0.00 | 0.00 | 202.6 | 30/30 | CV>5% |
| In-Memory Buffering | 500 MB | 0 | - | - | - | - | - | - | - | 0/0 | 30 gagal |
| Chunked-Streaming + Envelope | 500 MB | 30 | 2.523 | 0.096 | 3.82 | 35.4 | 0.00 | 0.00 | 198.4 | 30/30 | OK |
| In-Memory Buffering | 1 GB | 0 | - | - | - | - | - | - | - | 0/0 | 30 gagal |
| Chunked-Streaming + Envelope | 1 GB | 30 | 5.880 | 0.438 | 7.45 | 35.4 | 0.00 | 0.00 | 175.1 | 30/30 | CV>5% |
