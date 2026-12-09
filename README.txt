ARSIPAMAN - ARSITEKTUR KRIPTOGRAFI FAIL-SAFE
Envelope Encryption + In-Memory Chunked-Streaming
=================================================

Purwarupa portal arsip digital: berkas dienkripsi AES-256-GCM dengan skema Envelope
Encryption (DEK dibungkus KEK di Key Management Service terpisah). Isi dokumentasi
mengenai penyimpanan kunci ada di docs/alur-penyimpanan-kunci.md.


STRUKTUR SEDERHANA
-------------------
kms.py                        -> Key Management Service (port 5001)
dummy_web.py                  -> Aplikasi web USULAN   (chunked-streaming, port 5000)
dummy_web_konvensional.py     -> Aplikasi web KONVENSIONAL (in-memory buffering, port 5000)
dummy_file.py                 -> Generator berkas dummy
pengujian/                    -> Skrip pengujian (benchmark, Y4, Y5, analisis)
docs/                         -> Dokumentasi alur penyimpanan kunci
uploads/                      -> Ciphertext (.enc); dibuat otomatis
arsip_dummy.db                -> SQLite metadata; dibuat otomatis


PERUBAHAN PENTING (BACA DULU)
-------------------------------
1. KMS WAJIB TOKEN.
   kms.py langsung keluar bila KMS_TOKEN tidak diisi minimal 32 karakter.
   Token yang sama harus diberikan ke aplikasi web, karena web memanggil KMS.

2. UPLOAD BUKAN MULTIPART LAGI.
   Berkas dikirim sebagai body mentah (Content-Type: application/octet-stream) dengan nama
   berkas pada header X-Filename. Penyebabnya: parser multipart Werkzeug men-spool plaintext
   berukuran >500 KB ke disk sebelum view dijalankan, sehingga status zero-footprint (Y4)
   tidak mungkin tercapai. Antarmuka web (tombol "Unggah Dokumen") sudah menyesuaikan
   otomatis; hanya pemanggilan manual lewat curl/klien lain yang perlu mengikuti protokol
   baru (lihat "Mengunggah lewat curl").

3. KEK MASIH TIDAK PERSISTEN.
   Setiap restart kms.py membuat KEK baru, sehingga arsip yang sudah diunggah sebelum
   restart tidak dapat didekripsi lagi. Ini perilaku sengaja untuk demonstrasi fail-safe dan
   yang diuji oleh uji isolasi kunci (Y5). Lihat docs/alur-penyimpanan-kunci.md bagian 7.


PRASYARAT
---------
Python 3.10+ dengan paket:

    pip install flask cryptography requests

Opsional (hanya bila ingin membuat ulang berkas dummy):

    pip install fpdf2 python-docx openpyxl

Berkas dummy dibaca dari ../Dummy_File (5MB, 10MB, 50MB, 100MB, 500MB, 1GB). Bila belum
ada, jalankan generator:  python3 dummy_file.py


CARA MENJALANKAN
-----------------
Semua perintah dijalankan dari direktori proyek ini.

Langkah 1 - buat token (sekali saja per sesi):

    export KMS_TOKEN=$(python3 -c "import secrets; print(secrets.token_hex(32))")
    echo "$KMS_TOKEN"

Catat nilainya. Token ini harus dipakai oleh KMS dan oleh aplikasi web.

Langkah 2 - jalankan KMS (terminal 1):

    python3 kms.py

KMS menolak start bila KMS_TOKEN kosong atau kurang dari 32 karakter. Tanpa token, semua
endpoint kecuali /kms/health membalas HTTP 401. Perhatikan: port KMS di-hardcode 5001 (env
PORT tidak berpengaruh pada kms.py); variabel PORT hanya berlaku untuk dummy_web.py.

Langkah 3 - jalankan aplikasi web (terminal 2, dengan token yang SAMA):

    export KMS_TOKEN=<token-dari-langkah-1>
    python3 dummy_web.py                # arsitektur usulan
    # atau
    python3 dummy_web_konvensional.py    # arsitektur konvensional

Buka http://127.0.0.1:5000

Bila token berbeda antara KMS dan web, setiap unggah/unduh gagal dengan HTTP 503
("KMS menolak permintaan (HTTP 401)").


VERIFIKASI CEPAT
----------------
    # health selalu dapat diakses tanpa token
    curl http://127.0.0.1:5001/kms/health

    # tanpa token -> 401
    curl -X POST http://127.0.0.1:5001/kms/encrypt-dek \
         -H 'Content-Type: application/json' -d '{"dek":"AAAA"}'

    # dengan token -> 200 {"encrypted_dek":...,"nonce_kek":...}
    curl -X POST http://127.0.0.1:5001/kms/encrypt-dek \
         -H "Authorization: Bearer $KMS_TOKEN" \
         -H 'Content-Type: application/json' -d '{"dek":"AAAA"}'


VARIABEL LINGKUNGAN
-------------------
KMS (kms.py):
  KMS_TOKEN        wajib, >=32 karakter (tanpa ini KMS tidak mau start)

Aplikasi web (dummy_web.py / dummy_web_konvensional.py):
  KMS_TOKEN        wajib sama dengan token KMS, agar request ke KMS diterima
  KMS_URL          default http://127.0.0.1:5001
  UPLOAD_FOLDER    default ./uploads
  DATABASE_FILE    default ./arsip_dummy.db
  MAX_CONTENT_LENGTH  default 2 GB
  PORT             default 5000 (hanya dummy_web.py; kms.py dan
                   dummy_web_konvensional.py memakai port hardcode)
  HOST             default 127.0.0.1 (hanya dummy_web.py)
  FLASK_DEBUG      default 0 (hanya dummy_web.py)
  PER_PAGE         default 10 (hanya dummy_web.py)
  SECRET_KEY       default acak per proses (hanya dummy_web.py)


MENGUNGGAH LEWAT CURL
----------------------
Antarmuka web sudah otomatis. Untuk klien manual, ikuti protokol body mentah.
Header X-Requested-With: XMLHttpRequest diperlukan agar respons berupa JSON; tanpa header
itu server membalas redirect HTML ke dasbor.

    curl -X POST http://127.0.0.1:5000/upload \
         -H 'X-Filename: dokumen.pdf' \
         -H 'X-Requested-With: XMLHttpRequest' \
         -H 'Content-Type: application/octet-stream' \
         --data-binary @10MB.pdf

Nama berkas pada header X-Filename harus URL-encoded bila mengandung karakter khusus.
Respons JSON berisi id dokumen, mis. {"ok":true,"filename":"10MB.pdf","id":1,...}.

MENGUNDUH (DEKRIPSI):
    curl -OJ http://127.0.0.1:5000/download/1

Plaintext hasil dekripsi dialirkan langsung, tidak pernah ditulis ke disk oleh server.


MENJALANKAN PENGUJIAN
---------------------
Skrip pengujian membuat token KMS sendiri, menyalakan KMS, dan mengisolasi direktori kerja.
KMS_TOKEN tidak perlu di-export untuk pengujian.

  Uji zero-footprint (Y4) - plaintext tidak boleh menyentuh disk:

      python3 pengujian/uji_zero_footprint.py --size 100
      python3 pengujian/uji_zero_footprint.py --size 100 --app-module dummy_web_konvensional

  Uji isolasi kunci (Y5) - KEK tidak boleh ada di memori/disk server web:

      python3 pengujian/uji_isolasi_kunci.py --size 10
      python3 pengujian/uji_isolasi_kunci.py --size 10 --app-module dummy_web_konvensional

  Benchmark performa (Y1-Y3), mode sintetis atau end-to-end:

      python3 pengujian/benchmark_arsitektur.py --sizes 5 10 --iterations 2 --warmup 0
      python3 pengujian/benchmark_arsitektur.py --end-to-end --sizes 5 10 --iterations 2 --warmup 0

  Analisis hasil benchmark (tabel + grafik + korelasi):

      python3 pengujian/analisis_data.py hasil_pengujian/benchmark/<run_id>

Penjelasan lengkap tiap skrip, opsi CLI, dan cara membaca hasil ada di pengujian/README.md.


ALUR EKSPERIMEN LENGKAP
------------------------
    python3 pengujian/benchmark_arsitektur.py --end-to-end --iterations 30 --warmup 1
    python3 pengujian/uji_zero_footprint.py --size 100 --iterations 3
    python3 pengujian/uji_isolasi_kunci.py --size 10 --iterations 3
    python3 pengujian/analisis_data.py hasil_pengujian/benchmark/<run_id>


GENERATOR FILE DUMMY
---------------------
dummy_file.py membuat berkas dummy berukuran tetap (PDF dengan padding komentar, DOCX/XLSX
dengan entri ZIP tersembunyi) sehingga ukuran berkas sesuai target tanpa merusak struktur:

    python3 dummy_file.py     # menghasilkan 1GB.pdf, 1GB.docx, 1GB.xlsx

Logika generator ini berasal dari skrip benchmark lama (fungsi generate_fixture pada
benchmark_enkripsi.py), yang kemudian dipindahkan ke dummy_file.py agar dapat dipakai ulang
oleh seluruh skrip pengujian.


CATATAN PRODUKSI
-----------------
- kms.py dan kedua aplikasi web menjalankan development server Flask (app.run). Untuk
  produksi gunakan WSGI server seperti gunicorn/waitress.
- KMS berjalan pada HTTP polos dengan bearer token statis. Untuk produksi gunakan mTLS,
  rotasi token, pembatasan jaringan, dan audit log per permintaan unwrap.
- KEK belum persisten dan belum ada jalur pemulihan kunci. Rencana jangka panjang: pindahkan
  KEK ke HSM/cloud KMS, tambahkan kek_version pada tabel dokumen, serta escrow kunci untuk
  pemulihan. Lihat docs/alur-penyimpanan-kunci.md.
