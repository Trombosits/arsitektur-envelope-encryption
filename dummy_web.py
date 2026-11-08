import os
import sqlite3
import base64
import requests
from flask import Flask, request, render_template_string, redirect, url_for, g, Response
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)

UPLOAD_FOLDER = 'uploads'
DATABASE_FILE = 'arsip_dummy.db'
KMS_URL = 'http://127.0.0.1:5001'  # URL Peladen KMS

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['DATABASE'] = DATABASE_FILE

# Konfigurasi Chunked-Streaming
CHUNK_SIZE = 64 * 1024 # 64 KB per blok (Plaintext)
ENCRYPTED_CHUNK_SIZE = CHUNK_SIZE + 12 + 16 # 64 KB + 12 Byte Nonce + 16 Byte GCM Tag

# ==========================================
# 1. KONFIGURASI SQLITE DATABASE
# ==========================================
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(app.config['DATABASE'])
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        # Tabel disesuaikan dengan kebutuhan Envelope Encryption
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS dokumen (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                filepath TEXT NOT NULL,
                size_mb REAL,
                encrypted_dek TEXT NOT NULL,
                nonce_kek TEXT NOT NULL,
                upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        db.commit()

# ==========================================
# 2. ANTARMUKA WEB
# ==========================================
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Sistem Arsip Web (Fail-Safe Crypto)</title>
    <style>
        body { font-family: sans-serif; background-color: #f4f7f6; margin: 40px; }
        .container { max-width: 800px; margin: auto; background: white; padding: 25px; border-radius: 8px; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        button { padding: 8px 12px; background-color: #0056b3; color: white; border: none; cursor: pointer; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Unggah Dokumen (Chunked-Streaming & Envelope Encryption)</h2>
        <form action="/upload" method="post" enctype="multipart/form-data">
            <input type="file" name="file" required>
            <button type="submit">Unggah & Enkripsi</button>
        </form>
        
        <h2>Daftar Dokumen di Database</h2>
        <table>
            <tr><th>ID</th><th>Nama File</th><th>Ukuran (MB)</th><th>Aksi</th></tr>
            {% for row in files %}
            <tr>
                <td>{{ row['id'] }}</td>
                <td>{{ row['filename'] }}</td>
                <td>{{ "%.2f"|format(row['size_mb']) }}</td>
                <td>
                    <!-- Menggunakan ID untuk mencari kunci kriptografi yang tepat di DB -->
                    <a href="/download/{{ row['id'] }}"><button>Dekripsi & Unduh</button></a>
                </td>
            </tr>
            {% endfor %}
        </table>
    </div>
</body>
</html>
"""

# ==========================================
# 3. RUTE APLIKASI
# ==========================================
@app.route('/')
def index():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM dokumen ORDER BY id DESC")
    return render_template_string(HTML_TEMPLATE, files=cursor.fetchall())

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files.get('file')
    if not file or file.filename == '':
        return "File tidak valid", 400

    filename = file.filename
    # File disimpan dengan ekstensi .enc (Ciphertext)
    file_id_hex = os.urandom(8).hex()
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], f"{file_id_hex}.enc")
    
    # 1. ENVELOPE ENCRYPTION - Membuat Kunci Sementara (DEK)
    dek = AESGCM.generate_key(bit_length=256)
    
    # 2. DECOUPLED KEY MANAGEMENT - Meminta KMS membungkus DEK
    kms_resp = requests.post(f"{KMS_URL}/kms/encrypt-dek", json={
        'dek': base64.b64encode(dek).decode('utf-8')
    })
    kms_data = kms_resp.json()
    encrypted_dek = kms_data['encrypted_dek']
    nonce_kek = kms_data['nonce_kek']

    # 3. IN-MEMORY CHUNKED-STREAMING (Enkripsi On-The-Fly)
    file_cipher = AESGCM(dek)
    bytes_processed = 0
    
    with open(filepath, 'wb') as f_out:
        while True:
            # Membaca data langsung ke RAM per potongan kecil (tanpa tulis ke disk sementara)
            chunk = file.stream.read(CHUNK_SIZE)
            if not chunk:
                break
            
            bytes_processed += len(chunk)
            nonce_chunk = os.urandom(12)
            ciphertext_chunk = file_cipher.encrypt(nonce_chunk, chunk, None)
            
            # Menyimpan ciphertext ke disk
            f_out.write(nonce_chunk + ciphertext_chunk)
            
    file_size_mb = bytes_processed / (1024 * 1024)

    # 4. Menyimpan Metadata dan Kunci Terbungkus ke SQLite
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO dokumen (filename, filepath, size_mb, encrypted_dek, nonce_kek) VALUES (?, ?, ?, ?, ?)",
        (filename, filepath, file_size_mb, encrypted_dek, nonce_kek)
    )
    db.commit()

    return redirect(url_for('index'))

@app.route('/download/<int:file_id>')
def download(file_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM dokumen WHERE id = ?", (file_id,))
    row = cursor.fetchone()
    
    if not row:
        return "Data tidak ditemukan", 404

    # 1. DECOUPLED KEY MANAGEMENT - Meminta KMS membuka DEK
    kms_resp = requests.post(f"{KMS_URL}/kms/decrypt-dek", json={
        'encrypted_dek': row['encrypted_dek'],
        'nonce_kek': row['nonce_kek']
    })
    
    if kms_resp.status_code != 200:
        return "Gagal mendekripsi kunci dari KMS", 403
        
    dek = base64.b64decode(kms_resp.json()['dek'])
    
    # 2. IN-MEMORY CHUNKED-STREAMING (Dekripsi On-The-Fly)
    def generate_decrypted_stream():
        file_cipher = AESGCM(dek)
        with open(row['filepath'], 'rb') as f_in:
            while True:
                encrypted_chunk = f_in.read(ENCRYPTED_CHUNK_SIZE)
                if not encrypted_chunk:
                    break
                
                nonce_chunk = encrypted_chunk[:12]
                ciphertext_data = encrypted_chunk[12:]
                
                # Mendekripsi di RAM dan langsung dikirim ke browser
                plaintext_chunk = file_cipher.decrypt(nonce_chunk, ciphertext_data, None)
                yield plaintext_chunk

    headers = {"Content-Disposition": f"attachment; filename={row['filename']}"}
    return Response(generate_decrypted_stream(), headers=headers)

if __name__ == '__main__':
    # Limit Flask agar tidak menulis berkas besar ke direktori temporer OS
    app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024 * 1024 
    init_db()
    # Web utama berjalan di port 5000
    app.run(debug=True, port=5000)