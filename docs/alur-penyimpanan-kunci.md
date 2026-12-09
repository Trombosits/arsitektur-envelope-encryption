# Alur Kerja Penyimpanan Kunci pada Envelope Encryption

Dokumen ini menjelaskan bagaimana kunci dibuat, dibungkus, disimpan, dan dipakai kembali
pada purwarupa arsitektur *fail-safe* di repositori ini. Acuannya adalah proposal
penelitian, khususnya bagian **2.1.3 Envelope Encryption**, **2.1.4 Decoupled Key
Management**, dan variabel **Y5 Status Isolasi Kunci**.

## 1. Prinsip yang Diikuti

Proposal mendefinisikan *Envelope Encryption* sebagai skema dua lapis:

> data dienkripsi dengan **Data Encryption Key (DEK)** sementara, lalu DEK itu dienkripsi
> dengan **Key Encryption Key (KEK)** yang tidak pernah meninggalkan KMS.

Konsekuensinya, dan inilah yang diterapkan di kode:

- **Tidak ada kata kunci yang dimasukkan pengguna.** Kunci enkripsi/dekripsi sepenuhnya
  dikelola sistem (DEK acak per berkas + KEK di KMS). Ini sengaja: menambahkan
  passphrase buatan pengguna akan mengubah skema menjadi *password-based encryption*,
  sehingga KEK tidak lagi menjadi satu-satunya pembungkus DEK dan klaim isolasi kunci
  (Y5) tidak lagi berlaku murni.
- **KEK hanya hidup di memori proses KMS.** Web server tidak pernah menerima atau
  menyimpan KEK.
- **DEK bersifat efemeral.** Dibuat baru untuk setiap berkas, tidak pernah disimpan
  dalam bentuk mentah, dan dibuang setelah pemrosesan selesai.

## 2. Tiga Nilai Kunci

| Nilai | Ukuran | Sifat | Peran |
|---|---|---|---|
| `KEK_MASTER_KEY` | 32 byte (AES-256) | Rahasia, hanya di KMS | Membungkus/membuka DEK |
| `DEK` | 32 byte (AES-256) | Rahasia, efemeral | Mengenkripsi isi berkas |
| `nonce` | 12 byte | Tidak rahasia, harus unik | Mencegah pengulangan nonce pada AES-GCM |

KEK dibuat sekali saat proses KMS hidup (`kms.py:11-12`):

```python
KEK_MASTER_KEY = AESGCM.generate_key(bit_length=256)
kms_cipher = AESGCM(KEK_MASTER_KEY)
```

Karena dibuat di memori tanpa penyimpanan persisten, KEK **hilang saat KMS berhenti**.
Ini bukan kebetulan: ia mendukung skenario *fail-safe* (arsip lama tidak dapat dibuka
bila KEK berganti), dan diuji langsung oleh `pengujian/uji_isolasi_kunci.py` pada langkah
"simulasi breach" (KMS dimatikan lalu dijalankan dengan KEK berbeda).

## 3. Alur Saat Enkripsi (Unggah)

```
Pengguna                Web Server                            KMS
   |                        |                                  |
   |-- unggah berkas ------>|                                  |
   |                        | 1. DEK = acak 256-bit            |
   |                        |    (dummy_web.py:299)            |
   |                        |                                  |
   |                        | 2. POST /kms/encrypt-dek ------->|
   |                        |    {dek: base64(DEK)}            |
   |                        |                                  | 3. nonce_kek = acak(12)
   |                        |                                  |    wrapped = AESGCM(KEK, DEK)
   |                        |<---- {encrypted_dek, nonce_kek}--|
   |                        |                                  |
   |                        | 4. Enkripsi isi berkas per chunk |
   |                        |    dengan DEK (AES-256-GCM),     |
   |                        |    tulis ke uploads/<id>.enc     |
   |                        |                                  |
   |                        | 5. INSERT ke SQLite:             |
   |                        |    encrypted_dek, nonce_kek,     |
   |                        |    metadata berkas               |
   |<-- sukses -------------|                                  |
   |                        |                                  |
   |              (DEK mentah dibuang dari memori)             |
```

Rujukan kode: `dummy_web.py:298-342` (usulan, *chunked-streaming*) dan
`dummy_web_konvensional.py:126-159` (konvensional, *in-memory buffering*). Kedua skenario
memakai alur kunci yang **identik**; perbedaannya hanya cara membaca isi berkas.
Berkas masuk sebagai body mentah (`application/octet-stream`) dan dibaca lewat
`request.stream`, sehingga parser multipart Werkzeug tidak pernah men-spool plaintext ke
disk (lihat §7).

Detail langkah:

1. **Pembuatan DEK** — `AESGCM.generate_key(bit_length=256)`, unik per berkas.
2. **Pembungkusan DEK** — `wrap_dek()` (`dummy_web.py:118-135`) mengirim DEK mentah ke
   `POST /kms/encrypt-dek`; KMS membalas DEK terbungkus + nonce KEK.
3. **Enkripsi isi** — setiap chunk (64 KB) dienkripsi dengan DEK; nonce 12 byte baru
   ditulis di depan tiap chunk: `nonce || ciphertext` (`dummy_web.py:307-318`).
4. **Persistensi** — hanya **DEK terbungkus** (`encrypted_dek`) dan `nonce_kek` yang
   masuk basis data (`dummy_web.py:323-338`). DEK mentah tidak pernah ditulis ke disk.

## 4. Alur Saat Dekripsi (Unduh)

```
Pengguna                Web Server                            KMS
   |                        |                                  |
   |-- GET /download/<id> ->|                                  |
   |                        | 1. Ambil encrypted_dek,          |
   |                        |    nonce_kek dari SQLite         |
   |                        |                                  |
   |                        | 2. POST /kms/decrypt-dek ------->|
   |                        |                                  | 3. DEK = AESGCM(KEK)
   |                        |                                  |    .decrypt(nonce_kek, wrapped)
   |                        |<------------- {dek: base64} -----|
   |                        |                                  |
   |                        | 4. Dekripsi ciphertext per chunk |
   |                        |    dengan DEK, hasil dialirkan   |
   |<-- stream plaintext ---|    (tidak ditulis ke disk)       |
   |                        |                                  |
   |              (DEK mentah dibuang dari memori)             |
```

Rujukan kode: `dummy_web.py:356-407` dan `dummy_web_konvensional.py:178-200`. Bila KMS
tidak tersedia atau KEK sudah berganti, `unwrap_dek()` gagal dan permintaan unduh
ditolak (HTTP 503/403) — arsip tetap tidak dapat direkonstruksi.

## 5. Di Mana Setiap Nilai Disimpan

| Nilai | Bentuk tersimpan | Lokasi | Masa hidup |
|---|---|---|---|
| KEK | Kunci mentah 32 byte | **Memori proses `kms.py`** | Selama proses KMS hidup |
| DEK | Kunci mentah 32 byte | **Memori proses web** (sesaat) | Hanya selama satu operasi unggah/unduh |
| DEK terbungkus | Base64 AES-GCM | Kolom `dokumen.encrypted_dek` (SQLite) | Permanen, ikut arsip |
| Nonce KEK | Base64, 12 byte | Kolom `dokumen.nonce_kek` (SQLite) | Permanen, ikut arsip |
| Nonce per chunk | Biner 12 byte | Prefix tiap chunk di `uploads/<id>.enc` | Permanen, ikut ciphertext |
| Ciphertext | Biner | `uploads/<id>.enc` | Permanen |
| Plaintext | — | **Tidak pernah disimpan** | — |

Dua kolom kunci di basis data didefinisikan pada `dummy_web.py:77-85`. Nonce bukan
rahasia, sehingga boleh disimpan berdampingan dengan ciphertext; yang wajib dijaga
hanyalah **keunikannya**, dan itu dipenuhi dengan `os.urandom(12)` per chunk.

Inilah inti *Decoupled Key Management*: berkas terenkripsi + DEK terbungkus boleh bocor
bersama basis data, tetapi tanpa KEK di KMS keduanya tidak berguna.

## 6. Ringkasan Rantai Kepercayaan

```
KEK  (hanya di KMS, tidak pernah keluar)
 └── membungkus DEK
      └── mengenkripsi berkas  →  uploads/<id>.enc
```

Yang tersimpan di sisi web (basis data + disk) hanyalah dua lapis terbawah. Lapisan
teratas (KEK) berada di proses terpisah, sehingga skenario *full-server breach* pada
web server hanya menghasilkan DEK terbungkus yang tidak dapat dibuka.

## 7. Batasan dan Catatan

- **KEK tidak persisten.** Setiap restart KMS membuat KEK baru, sehingga arsip lama
  tidak dapat didekripsi. Perilaku ini disengaja untuk demonstrasi *fail-safe* dan diuji
  di Y5. Untuk pemakaian produksi, KEK harus disimpan pada penyimpanan kunci persisten
  (HSM atau layanan KMS nyata), bukan di memori proses.
- **Tidak ada pemulihan kunci.** Tidak ada jalur administratif untuk membuka arsip bila
  KMS atau KEK hilang; ini konsekuensi yang diinginkan dari isolasi kunci.
- **AES-GCM bukan *key-committing* secara formal.** Proposal (2.1.3) menyebut kriteria
  ini sebagai ideal. Di implementasi ini risiko ambiguitas lintas-kunci ditekan dengan
  DEK unik per berkas dan nonce unik per chunk, namun bukan jaminan formal.
- **Kanal KMS memakai bearer token, bukan autentikasi penuh.** `kms.py` menolak start bila
  `KMS_TOKEN` < 32 karakter, dan endpoint selain `/kms/health` membalas 401 tanpa token sah.
  Ini menutup pemanggilan liar, tetapi token masih statis dan berjalan pada HTTP polos;
  untuk produksi gunakan mTLS + rotasi token + jaringan terbatas.
- **Y4 (zero-footprint) terpenuhi.** Berkas diterima sebagai body mentah dan dibaca lewat
  `request.stream`; parser multipart Werkzeug (spool >500 KB ke disk) tidak pernah aktif.
  Diuji via `pengujian/uji_zero_footprint.py`: `plaintext_pernah_ke_disk = false`.

## 8. Rujukan Kode

| Berkas | Bagian |
|---|---|
| `kms.py:11-12` | Pembuatan KEK di memori |
| `kms.py:18-31` | `POST /kms/encrypt-dek` — membungkus DEK |
| `kms.py:33-45` | `POST /kms/decrypt-dek` — membuka DEK |
| `dummy_web.py:118-154` | `wrap_dek()` / `unwrap_dek()` |
| `dummy_web.py:298-342` | Alur unggah (chunked-streaming) |
| `dummy_web.py:356-407` | Alur unduh (streaming) |
| `dummy_web_konvensional.py:126-159` | Alur unggah (in-memory buffering) |
| `dummy_web_konvensional.py:178-200` | Alur unduh (in-memory buffering) |
| `pengujian/uji_isolasi_kunci.py` | Verifikasi Y5 (KEK absen di web/disk) |
