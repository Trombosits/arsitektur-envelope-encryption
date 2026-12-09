import base64
import os
import sqlite3
from urllib.parse import unquote

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, Response, g, jsonify, redirect, render_template_string, request, url_for

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER') or os.path.join(BASE_DIR, 'uploads')
DATABASE_FILE = os.getenv('DATABASE_FILE') or os.path.join(BASE_DIR, 'arsip_dummy.db')
KMS_URL = os.getenv('KMS_URL', 'http://127.0.0.1:5001').rstrip('/')  # URL Peladen KMS
KMS_TOKEN = os.getenv('KMS_TOKEN', '')
KMS_HEADERS = {'Authorization': f'Bearer {KMS_TOKEN}'} if KMS_TOKEN else {}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['DATABASE'] = os.path.abspath(DATABASE_FILE)
app.config['MAX_CONTENT_LENGTH'] = int(
    os.getenv('MAX_CONTENT_LENGTH', str(2 * 1024 * 1024 * 1024))
)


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
    <title>Sistem Arsip Web (Envelope Encryption)</title>
    <style>
        body { font-family: sans-serif; background-color: #f4f7f6; margin: 40px; }
        .container { max-width: 800px; margin: auto; background: white; padding: 25px; border-radius: 8px; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        button { padding: 8px 12px; background-color: #0056b3; color: white; border: none; cursor: pointer; }
        button:disabled { background-color: #888; cursor: not-allowed; }
        #statusMsg { margin-top: 10px; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Unggah Dokumen (Envelope Encryption - Non-Streaming)</h2>
        <form id="uploadForm">
            <input type="file" id="fileInput" name="file" required>
            <button type="submit" id="submitBtn">Unggah & Enkripsi</button>
        </form>
        <div id="statusMsg"></div>
        
        <h2>Daftar Dokumen di Database</h2>
        <table>
            <tr><th>ID</th><th>Nama File</th><th>Ukuran (MB)</th><th>Aksi</th></tr>
            {% for row in files %}
            <tr>
                <td>{{ row['id'] }}</td>
                <td>{{ row['filename'] }}</td>
                <td>{{ "%.2f"|format(row['size_mb']) }}</td>
                <td>
                    <a href="/download/{{ row['id'] }}"><button type="button">Dekripsi & Unduh</button></a>
                </td>
            </tr>
            {% endfor %}
        </table>
    </div>

    <script>
        document.getElementById('uploadForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            
            const fileInput = document.getElementById('fileInput');
            const submitBtn = document.getElementById('submitBtn');
            const statusMsg = document.getElementById('statusMsg');
            
            if (!fileInput.files.length) return;
            const file = fileInput.files[0];

            submitBtn.disabled = true;
            statusMsg.style.color = '#0056b3';
            statusMsg.textContent = 'Mengunggah dan mengenkripsi berkas...';

            try {
                const response = await fetch('/upload', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/octet-stream',
                        'X-Filename': encodeURIComponent(file.name),
                        'X-Requested-With': 'XMLHttpRequest'
                    },
                    body: file
                });

                if (response.ok) {
                    window.location.reload();
                } else {
                    const errText = await response.text();
                    statusMsg.style.color = 'red';
                    statusMsg.textContent = 'Error (' + response.status + '): ' + errText;
                    submitBtn.disabled = false;
                }
            } catch (err) {
                statusMsg.style.color = 'red';
                statusMsg.textContent = 'Terjadi kesalahan jaringan: ' + err.message;
                submitBtn.disabled = false;
            }
        });
    </script>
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
    # Berkas dikirim sebagai body mentah (application/octet-stream) agar tidak pernah
    # disentuh parser multipart Werkzeug, yang men-spool plaintext >500 KB ke disk.
    nama = unquote(request.headers.get('X-Filename') or '').strip()
    if not nama:
        return "Nama berkas tidak dikirim pada header X-Filename", 400

    # Menggunakan os.path.basename untuk mencegah serangan path traversal pada nama file
    filename = os.path.basename(nama)
    file_id_hex = os.urandom(8).hex()
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], f"{file_id_hex}.enc")

    # 1. ENVELOPE ENCRYPTION - Membuat Kunci Sementara (DEK)
    dek = AESGCM.generate_key(bit_length=256)

    # 2. DECOUPLED KEY MANAGEMENT - Meminta KMS membungkus DEK
    try:
        kms_resp = requests.post(f"{KMS_URL}/kms/encrypt-dek", headers=KMS_HEADERS, json={
            'dek': base64.b64encode(dek).decode('utf-8')
        })
    except requests.RequestException:
        return "Tidak dapat terhubung ke server KMS", 503

    if kms_resp.status_code != 200:
        return "Gagal mengenkripsi kunci pada KMS", 503

    kms_data = kms_resp.json()
    encrypted_dek = kms_data['encrypted_dek']
    nonce_kek = kms_data['nonce_kek']

    # 3. FULL-FILE IN-MEMORY ENCRYPTION (Tanpa Chunked Streaming)
    plaintext_data = request.stream.read()  # Memuat seluruh berkas ke RAM sekaligus
    file_cipher = AESGCM(dek)
    nonce = os.urandom(12)
    ciphertext_data = file_cipher.encrypt(nonce, plaintext_data, None)

    # Menyimpan 12-byte nonce di awal berkas diikuti ciphertext utuh
    with open(filepath, 'wb') as f_out:
        f_out.write(nonce + ciphertext_data)

    file_size_mb = len(plaintext_data) / (1024 * 1024)

    # 4. Menyimpan Metadata dan Kunci Terbungkus ke SQLite
    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO dokumen (filename, filepath, size_mb, encrypted_dek, nonce_kek) VALUES (?, ?, ?, ?, ?)",
        (filename, filepath, file_size_mb, encrypted_dek, nonce_kek)
    )
    db.commit()

    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify(ok=True, id=cursor.lastrowid, filename=filename,
                       size_bytes=len(plaintext_data))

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
    try:
        kms_resp = requests.post(f"{KMS_URL}/kms/decrypt-dek", headers=KMS_HEADERS, json={
            'encrypted_dek': row['encrypted_dek'],
            'nonce_kek': row['nonce_kek']
        })
    except requests.RequestException:
        return "Tidak dapat terhubung ke server KMS", 503

    if kms_resp.status_code != 200:
        return "Gagal mendekripsi kunci dari KMS", 403

    dek = base64.b64decode(kms_resp.json()['dek'])

    # 2. FULL-FILE IN-MEMORY DECRYPTION (Tanpa Chunked Streaming)
    with open(row['filepath'], 'rb') as f_in:
        encrypted_file_data = f_in.read()  # Memuat seluruh berkas terenkripsi ke RAM sekaligus

    nonce = encrypted_file_data[:12]
    ciphertext_data = encrypted_file_data[12:]

    file_cipher = AESGCM(dek)
    plaintext_data = file_cipher.decrypt(nonce, ciphertext_data, None)

    headers = {"Content-Disposition": f'attachment; filename="{row["filename"]}"'}
    return Response(plaintext_data, headers=headers)


if __name__ == '__main__':
    app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024 * 1024
    init_db()
    app.run(debug=True, port=5000)