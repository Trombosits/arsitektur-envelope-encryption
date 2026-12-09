import base64
import math
import mimetypes
import os
import sqlite3
import time
from datetime import datetime
from urllib.parse import quote, unquote

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER') or os.path.join(BASE_DIR, 'uploads')
DATABASE_FILE = os.getenv('DATABASE_FILE') or os.path.join(BASE_DIR, 'arsip_dummy.db')
KMS_URL = os.getenv('KMS_URL', 'http://127.0.0.1:5001').rstrip('/')
KMS_TOKEN = os.getenv('KMS_TOKEN', '')
KMS_HEADERS = {'Authorization': f'Bearer {KMS_TOKEN}'} if KMS_TOKEN else {}

PER_PAGE = int(os.getenv('PER_PAGE', '10'))
MAX_CONTENT_LENGTH = int(os.getenv('MAX_CONTENT_LENGTH', str(2 * 1024 * 1024 * 1024)))

# Konfigurasi Chunked-Streaming
CHUNK_SIZE = 64 * 1024  # 64 KB per blok (Plaintext)
ENCRYPTED_CHUNK_SIZE = CHUNK_SIZE + 12 + 16  # Nonce (12) + GCM Tag (16)

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv('SECRET_KEY') or os.urandom(32),
    UPLOAD_FOLDER=UPLOAD_FOLDER,
    DATABASE=os.path.abspath(DATABASE_FILE),
    MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH,
    MAX_FORM_MEMORY_SIZE=MAX_CONTENT_LENGTH,
)


class KMSUnavailable(Exception):
    pass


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
        db.execute('''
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
        columns = {row['name'] for row in db.execute('PRAGMA table_info(dokumen)')}
        if 'size_bytes' not in columns:
            db.execute('ALTER TABLE dokumen ADD COLUMN size_bytes INTEGER')
            db.execute(
                'UPDATE dokumen SET size_bytes = CAST(ROUND(size_mb * 1048576) AS INTEGER) '
                'WHERE size_bytes IS NULL'
            )
        if 'download_count' not in columns:
            db.execute(
                'ALTER TABLE dokumen ADD COLUMN download_count INTEGER NOT NULL DEFAULT 0'
            )
        db.commit()


# ==========================================
# 2. INTEGRASI KMS (DECOUPLED KEY MANAGEMENT)
# ==========================================
def kms_health(timeout=3):
    started = time.monotonic()
    try:
        response = requests.get(f'{KMS_URL}/kms/health', headers=KMS_HEADERS, timeout=timeout)
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        return {'ok': False, 'error': str(exc), 'latency_ms': None}
    return {
        'ok': payload.get('status') == 'ok',
        'latency_ms': round((time.monotonic() - started) * 1000, 1),
    }


def wrap_dek(dek):
    try:
        response = requests.post(
            f'{KMS_URL}/kms/encrypt-dek',
            json={'dek': base64.b64encode(dek).decode('utf-8')},
            headers=KMS_HEADERS,
            timeout=10,
        )
    except requests.RequestException as exc:
        raise KMSUnavailable(str(exc)) from exc

    if response.status_code != 200:
        raise KMSUnavailable(f'KMS menolak permintaan (HTTP {response.status_code})')

    try:
        payload = response.json()
        return payload['encrypted_dek'], payload['nonce_kek']
    except (ValueError, KeyError) as exc:
        raise KMSUnavailable('Respons KMS tidak valid') from exc


def unwrap_dek(encrypted_dek, nonce_kek):
    try:
        response = requests.post(
            f'{KMS_URL}/kms/decrypt-dek',
            json={'encrypted_dek': encrypted_dek, 'nonce_kek': nonce_kek},
            headers=KMS_HEADERS,
            timeout=10,
        )
    except requests.RequestException as exc:
        raise KMSUnavailable(str(exc)) from exc

    if response.status_code != 200:
        raise KMSUnavailable('KMS menolak membuka DEK (akses ditolak atau data rusak)')

    try:
        return base64.b64decode(response.json()['dek'])
    except (ValueError, KeyError) as exc:
        raise KMSUnavailable('Respons KMS tidak valid') from exc


# ==========================================
# 3. UTILITAS
# ==========================================
def wants_json():
    return request.headers.get('X-Requested-With') == 'XMLHttpRequest'


def error_response(message, status):
    if wants_json():
        return jsonify(ok=False, error=message), status
    flash(message, 'error')
    return redirect(url_for('dashboard'))


def stored_path(path):
    if not path:
        return path
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    return path


def safe_remove(path):
    try:
        real = os.path.realpath(path)
        root = os.path.realpath(app.config['UPLOAD_FOLDER'])
        if os.path.commonpath([real, root]) != root or not os.path.isfile(real):
            return False
        os.remove(real)
        return True
    except (OSError, ValueError):
        return False


def display_path(path):
    try:
        relative = os.path.relpath(path, BASE_DIR)
        return path if relative.startswith('..') else relative
    except ValueError:
        return path


BULAN = ['Jan', 'Feb', 'Mar', 'Apr', 'Mei', 'Jun', 'Jul', 'Agu', 'Sep', 'Okt', 'Nov', 'Des']


@app.template_filter('dt')
def format_datetime(value):
    if not value:
        return '-'
    try:
        parsed = datetime.strptime(str(value)[:19], '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return value
    return f'{parsed.day:02d} {BULAN[parsed.month - 1]} {parsed.year} · {parsed:%H:%M}'


@app.template_filter('ext')
def file_extension(filename):
    parts = (filename or '').rsplit('.', 1)
    if len(parts) == 2 and parts[1]:
        return parts[1][:4].upper()
    return 'FILE'


# ==========================================
# 4. RUTE APLIKASI
# ==========================================
@app.get('/')
def dashboard():
    query = request.args.get('q', '').strip()
    try:
        page = max(int(request.args.get('page', 1)), 1)
    except (TypeError, ValueError):
        page = 1

    where = ''
    params = []
    if query:
        where = 'WHERE filename LIKE ?'
        params.append(f'%{query}%')

    db = get_db()
    total_files = db.execute(
        f'SELECT COUNT(*) AS c FROM dokumen {where}', params
    ).fetchone()['c']
    pages = max(1, math.ceil(total_files / PER_PAGE))
    page = min(page, pages)

    files = db.execute(
        f'SELECT * FROM dokumen {where} ORDER BY id DESC LIMIT ? OFFSET ?',
        (*params, PER_PAGE, (page - 1) * PER_PAGE),
    ).fetchall()

    overall = db.execute(
        'SELECT COUNT(*) AS files, '
        'COALESCE(SUM(size_bytes), 0) AS bytes, '
        'COALESCE(SUM(download_count), 0) AS downloads, '
        'MAX(upload_time) AS last_upload '
        'FROM dokumen'
    ).fetchone()

    stats = {
        'total_files': overall['files'],
        'total_bytes': overall['bytes'] or 0,
        'total_downloads': overall['downloads'] or 0,
        'last_upload': overall['last_upload'],
    }

    start = max(1, page - 2)
    end = min(pages, page + 2)

    return render_template_string(
        PAGE_TEMPLATE,
        styles=STYLES,
        scripts=SCRIPTS,
        files=files,
        stats=stats,
        q=query,
        kms_url=KMS_URL,
        pagination={
            'page': page,
            'pages': pages,
            'total': total_files,
            'window': list(range(start, end + 1)),
        },
        max_upload_mb=MAX_CONTENT_LENGTH // (1024 * 1024),
    )


@app.post('/upload')
def upload():
    # Berkas dikirim sebagai body mentah (application/octet-stream) agar tidak pernah
    # disentuh parser multipart Werkzeug, yang men-spool plaintext >500 KB ke disk.
    nama = unquote(request.headers.get('X-Filename') or '').strip()
    if not nama:
        return error_response('Nama berkas tidak dikirim pada header X-Filename.', 400)
    if request.content_length in (None, 0):
        return error_response('Berkas kosong.', 400)

    filename = os.path.basename(nama.replace('\\', '/'))
    filename = ''.join(ch for ch in filename if ch.isprintable())[:255] or 'dokumen'

    stored_name = f'{os.urandom(8).hex()}.enc'
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], stored_name)

    # 1. ENVELOPE ENCRYPTION - Membuat Kunci Sementara (DEK)
    dek = AESGCM.generate_key(bit_length=256)

    # 2. DECOUPLED KEY MANAGEMENT - Meminta KMS membungkus DEK
    try:
        encrypted_dek, nonce_kek = wrap_dek(dek)
    except KMSUnavailable as exc:
        return error_response(f'KMS tidak tersedia: {exc}', 503)

    # 3. IN-MEMORY CHUNKED-STREAMING (Enkripsi On-The-Fly)
    cipher = AESGCM(dek)
    bytes_processed = 0
    try:
        with open(filepath, 'wb') as output:
            while True:
                chunk = request.stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                bytes_processed += len(chunk)
                nonce = os.urandom(12)
                output.write(nonce + cipher.encrypt(nonce, chunk, None))
    except OSError as exc:
        safe_remove(filepath)
        return error_response(f'Gagal menulis berkas terenkripsi: {exc}', 500)

    # 4. Menyimpan Metadata dan Kunci Terbungkus ke SQLite
    try:
        db = get_db()
        cursor = db.execute(
            'INSERT INTO dokumen '
            '(filename, filepath, size_mb, size_bytes, encrypted_dek, nonce_kek) '
            'VALUES (?, ?, ?, ?, ?, ?)',
            (
                filename,
                display_path(filepath),
                bytes_processed / (1024 * 1024),
                bytes_processed,
                encrypted_dek,
                nonce_kek,
            ),
        )
        db.commit()
    except sqlite3.Error as exc:
        safe_remove(filepath)
        return error_response(f'Gagal menyimpan metadata: {exc}', 500)

    if wants_json():
        return jsonify(
            ok=True,
            id=cursor.lastrowid,
            filename=filename,
            size_bytes=bytes_processed,
        )

    flash(f'“{filename}” berhasil diunggah dan dienkripsi.', 'success')
    return redirect(url_for('dashboard'))


@app.get('/download/<int:file_id>')
def download(file_id):
    db = get_db()
    row = db.execute('SELECT * FROM dokumen WHERE id = ?', (file_id,)).fetchone()
    if row is None:
        abort(404)

    try:
        dek = unwrap_dek(row['encrypted_dek'], row['nonce_kek'])
    except KMSUnavailable as exc:
        return Response(
            f'Gagal mendekripsi kunci dari KMS: {exc}',
            status=503,
            mimetype='text/plain',
        )

    db.execute(
        'UPDATE dokumen SET download_count = download_count + 1 WHERE id = ?', (file_id,)
    )
    db.commit()

    path = stored_path(row['filepath'])
    if not os.path.isfile(path):
        abort(404)

    def generate_decrypted_stream():
        cipher = AESGCM(dek)
        with open(path, 'rb') as source:
            while True:
                encrypted_chunk = source.read(ENCRYPTED_CHUNK_SIZE)
                if not encrypted_chunk:
                    break
                nonce_chunk = encrypted_chunk[:12]
                ciphertext_chunk = encrypted_chunk[12:]
                yield cipher.decrypt(nonce_chunk, ciphertext_chunk, None)

    safe_name = ' '.join(row['filename'].replace('"', '').split()) or 'dokumen'
    ascii_name = safe_name.encode('ascii', 'ignore').decode('ascii') or 'dokumen'
    mimetype = mimetypes.guess_type(safe_name)[0] or 'application/octet-stream'

    headers = {
        'Content-Disposition': (
            f'attachment; filename="{ascii_name}"; '
            f"filename*=UTF-8''{quote(safe_name)}"
        ),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
    }
    if row['size_bytes'] is not None:
        headers['Content-Length'] = str(row['size_bytes'])

    return Response(generate_decrypted_stream(), headers=headers, mimetype=mimetype)


@app.post('/delete/<int:file_id>')
def delete(file_id):
    db = get_db()
    row = db.execute('SELECT * FROM dokumen WHERE id = ?', (file_id,)).fetchone()
    if row is None:
        if wants_json():
            return jsonify(ok=False, error='Dokumen tidak ditemukan.'), 404
        flash('Dokumen tidak ditemukan.', 'error')
        return redirect(url_for('dashboard'))

    safe_remove(stored_path(row['filepath']))

    db.execute('DELETE FROM dokumen WHERE id = ?', (file_id,))
    db.commit()

    if wants_json():
        return jsonify(ok=True, id=file_id)

    flash(f'“{row["filename"]}” telah dihapus.', 'success')
    return redirect(url_for('dashboard'))


@app.get('/api/files/<int:file_id>')
def file_detail(file_id):
    row = get_db().execute(
        'SELECT * FROM dokumen WHERE id = ?', (file_id,)
    ).fetchone()
    if row is None:
        return jsonify(ok=False, error='Dokumen tidak ditemukan.'), 404

    return jsonify(
        ok=True,
        file={
            'id': row['id'],
            'filename': row['filename'],
            'filepath': row['filepath'],
            'size_bytes': row['size_bytes'],
            'upload_time': row['upload_time'],
            'download_count': row['download_count'],
            'encrypted_dek': row['encrypted_dek'],
            'nonce_kek': row['nonce_kek'],
            'download_url': url_for('download', file_id=row['id']),
        },
    )


@app.get('/api/kms/status')
def kms_status():
    return jsonify({'url': KMS_URL, **kms_health()})


@app.errorhandler(RequestEntityTooLarge)
def handle_large_upload(error):
    limit_mb = app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)
    message = f'Ukuran berkas melebihi batas maksimum {limit_mb} MB.'
    if wants_json():
        return jsonify(ok=False, error=message), 413
    flash(message, 'error')
    return redirect(url_for('dashboard'))


# ==========================================
# 5. ANTARMUKA WEB (HTML + CSS + JS)
# ==========================================
STYLES = """
:root {
  --bg: #f4f6fb;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --border: #e6e9f0;
  --text: #0f172a;
  --text-soft: #334155;
  --muted: #64748b;
  --primary: #4f46e5;
  --primary-600: #4338ca;
  --primary-soft: #eef2ff;
  --danger: #dc2626;
  --danger-600: #b91c1c;
  --danger-soft: #fef2f2;
  --success: #059669;
  --success-soft: #ecfdf5;
  --radius: 14px;
  --radius-sm: 9px;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
  --shadow-md: 0 12px 32px rgba(15, 23, 42, 0.08);
  --shadow-lg: 0 24px 60px rgba(15, 23, 42, 0.18);
  --font: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: "SFMono-Regular", ui-monospace, "JetBrains Mono", Menlo, Consolas, monospace;
}

*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; }

body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

a { color: var(--primary); text-decoration: none; }
a:hover { color: var(--primary-600); }
h1, h2, p, dl, dd { margin: 0; }
svg { width: 18px; height: 18px; flex: none; }
.muted { color: var(--muted); }
.nowrap { white-space: nowrap; }
.is-center { text-align: center; }
.is-right { text-align: right; }

.app { display: flex; min-height: 100vh; }

.sidebar {
  position: sticky;
  top: 0;
  display: flex;
  flex-direction: column;
  width: 264px;
  height: 100vh;
  flex: none;
  padding: 22px 16px 18px;
  background: linear-gradient(180deg, #0b1221 0%, #111a2f 100%);
  color: #cbd5e1;
}

.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 4px 8px 20px;
  color: inherit;
}
.brand:hover { color: #fff; }

.brand__logo {
  display: grid;
  place-items: center;
  width: 40px;
  height: 40px;
  border-radius: 12px;
  color: #fff;
  background: linear-gradient(135deg, #6366f1, #8b5cf6);
  box-shadow: 0 8px 20px rgba(99, 102, 241, 0.35);
}
.brand__logo svg { width: 21px; height: 21px; }

.brand__text { display: flex; flex-direction: column; line-height: 1.25; }
.brand__text strong { color: #fff; font-size: 16px; letter-spacing: -0.01em; }
.brand__text small {
  color: #7c8aa5;
  font-size: 11px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
}

.nav { display: flex; flex-direction: column; gap: 4px; }
.nav__label {
  padding: 14px 12px 8px;
  color: #667892;
  font-size: 10.5px;
  font-weight: 600;
  letter-spacing: 0.1em;
  text-transform: uppercase;
}
.nav__item {
  display: flex;
  align-items: center;
  gap: 11px;
  width: 100%;
  padding: 10px 12px;
  border: 0;
  border-radius: var(--radius-sm);
  background: transparent;
  color: #b9c4d6;
  font: inherit;
  font-size: 13.5px;
  text-align: left;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease;
}
.nav__item svg { width: 18px; height: 18px; opacity: 0.9; }
.nav__item:hover { background: rgba(148, 163, 184, 0.1); color: #fff; }
.nav__item.is-active {
  background: linear-gradient(135deg, rgba(99, 102, 241, 0.9), rgba(79, 70, 229, 0.9));
  color: #fff;
  box-shadow: 0 8px 20px rgba(79, 70, 229, 0.28);
}

.sidebar__kms { margin-top: auto; }
.kms-card {
  padding: 13px;
  border: 1px solid rgba(148, 163, 184, 0.16);
  border-radius: 12px;
  background: rgba(15, 23, 42, 0.4);
}
.kms-card__row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
  color: #e2e8f0;
  font-size: 13px;
  font-weight: 600;
}
.kms-card__url {
  display: block;
  overflow: hidden;
  padding: 6px 8px;
  border-radius: 7px;
  background: rgba(2, 6, 23, 0.55);
  color: #93c5fd;
  font-family: var(--mono);
  font-size: 11px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.kms-card small {
  display: block;
  margin-top: 8px;
  color: #64748b;
  font-size: 10.5px;
  line-height: 1.45;
}

.dot {
  width: 8px;
  height: 8px;
  flex: none;
  border-radius: 50%;
  background: #64748b;
  box-shadow: 0 0 0 3px rgba(100, 116, 139, 0.18);
}
.dot.is-ok { background: #34d399; box-shadow: 0 0 0 3px rgba(52, 211, 153, 0.18); }
.dot.is-bad { background: #f87171; box-shadow: 0 0 0 3px rgba(248, 113, 113, 0.18); }

.sidebar__footer {
  display: flex;
  justify-content: space-between;
  padding: 16px 8px 0;
  color: #55647d;
  font-size: 10.5px;
  letter-spacing: 0.05em;
  text-transform: uppercase;
}

.main { width: 100%; max-width: 1280px; padding: 28px 34px 60px; }

.topbar {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
  margin-bottom: 22px;
}
.topbar__titles h1 { font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
.topbar__titles p { margin-top: 3px; color: var(--muted); font-size: 13px; }
.topbar__actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  justify-content: flex-end;
}

.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  padding: 9px 14px;
  border: 1px solid transparent;
  border-radius: 9px;
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  line-height: 1.2;
  cursor: pointer;
  white-space: nowrap;
  transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease,
    box-shadow 0.15s ease, transform 0.05s ease;
}
.btn:active { transform: translateY(1px); }
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn svg { width: 16px; height: 16px; }

.btn-primary {
  background: linear-gradient(135deg, #6366f1, #4f46e5);
  color: #fff;
  box-shadow: 0 6px 16px rgba(79, 70, 229, 0.25);
}
.btn-primary:hover:not(:disabled) { background: linear-gradient(135deg, #4f46e5, #4338ca); color: #fff; }

.btn-ghost {
  border-color: var(--border);
  background: var(--surface);
  color: var(--text-soft);
  box-shadow: var(--shadow-sm);
}
.btn-ghost:hover { border-color: #cdd4e2; background: var(--surface-2); color: var(--text); }

.btn-danger {
  background: var(--danger);
  color: #fff;
  box-shadow: 0 6px 16px rgba(220, 38, 38, 0.22);
}
.btn-danger:hover:not(:disabled) { background: var(--danger-600); color: #fff; }

.btn-icon {
  width: 34px;
  height: 34px;
  padding: 0;
  border-color: var(--border);
  background: var(--surface);
  color: var(--muted);
}
.btn-icon:hover { background: var(--primary-soft); border-color: #c7d2fe; color: var(--primary); }
.btn-icon--danger:hover { background: var(--danger-soft); border-color: #fecaca; color: var(--danger); }

.btn-mini {
  padding: 4px 9px;
  border-color: var(--border);
  background: var(--surface);
  color: var(--muted);
  font-size: 11.5px;
}
.btn-mini:hover { color: var(--primary); border-color: #c7d2fe; }

.pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 6px 11px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}
.pill--muted { background: #eef1f6; color: var(--muted); }
.pill--ok { background: var(--success-soft); color: var(--success); }
.pill--bad { background: var(--danger-soft); color: var(--danger); }

.flashes { display: flex; flex-direction: column; gap: 10px; margin-bottom: 18px; }
.flash {
  padding: 11px 14px;
  border: 1px solid transparent;
  border-radius: 10px;
  font-size: 13px;
}
.flash--success { background: var(--success-soft); border-color: #a7f3d0; color: #065f46; }
.flash--error { background: var(--danger-soft); border-color: #fecaca; color: #991b1b; }
.flash--info { background: var(--primary-soft); border-color: #c7d2fe; color: #3730a3; }

.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
  gap: 16px;
  margin-bottom: 22px;
}
.stat {
  display: flex;
  align-items: flex-start;
  gap: 14px;
  padding: 18px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  box-shadow: var(--shadow-sm);
}
.stat__icon { display: grid; place-items: center; width: 42px; height: 42px; flex: none; border-radius: 12px; }
.stat__icon svg { width: 20px; height: 20px; }
.stat__icon--indigo { background: #eef2ff; color: #4f46e5; }
.stat__icon--sky { background: #eff6ff; color: #0284c7; }
.stat__icon--emerald { background: #ecfdf5; color: #059669; }
.stat__icon--amber { background: #fffbeb; color: #d97706; }
.stat__label { color: var(--muted); font-size: 12px; font-weight: 600; letter-spacing: 0.02em; }
.stat__value { margin-top: 2px; font-size: 23px; font-weight: 700; letter-spacing: -0.03em; line-height: 1.2; }
.stat__value.is-ok { color: var(--success); }
.stat__value.is-bad { color: var(--danger); }
.stat__hint { margin-top: 2px; color: #94a3b8; font-size: 11.5px; word-break: break-all; }

.panel {
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  box-shadow: var(--shadow-sm);
  overflow: hidden;
}
.panel__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
  flex-wrap: wrap;
  padding: 18px 20px;
  border-bottom: 1px solid var(--border);
}
.panel__head h2 { font-size: 15px; font-weight: 700; letter-spacing: -0.01em; }
.panel__head p { margin-top: 2px; font-size: 12.5px; }

.search { position: relative; display: flex; align-items: center; min-width: 260px; }
.search > svg {
  position: absolute;
  left: 11px;
  width: 16px;
  height: 16px;
  color: #94a3b8;
  pointer-events: none;
}
.search input {
  width: 100%;
  padding: 9px 32px 9px 34px;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: var(--surface-2);
  color: var(--text);
  font: inherit;
  font-size: 13px;
  outline: none;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, background 0.15s ease;
}
.search input:focus {
  border-color: #a5b4fc;
  background: #fff;
  box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.12);
}
.search__clear {
  position: absolute;
  right: 9px;
  display: grid;
  place-items: center;
  width: 20px;
  height: 20px;
  border-radius: 50%;
  background: #e2e8f0;
  color: #475569;
  font-size: 14px;
  line-height: 1;
}
.search__clear:hover { background: #cbd5e1; color: var(--text); }

.table-wrap { overflow-x: auto; }
.table { width: 100%; border-collapse: collapse; font-size: 13px; }
.table th {
  padding: 11px 20px;
  background: #fafbfe;
  color: #8a97ab;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  text-align: left;
  white-space: nowrap;
}
.table td {
  padding: 13px 20px;
  border-top: 1px solid #f0f3f8;
  vertical-align: middle;
  color: var(--text-soft);
}
.table tbody tr { transition: background 0.12s ease; }
.table tbody tr:hover { background: #fafbff; }

.file { display: flex; align-items: center; gap: 12px; min-width: 210px; }
.file__ext {
  display: grid;
  place-items: center;
  width: 38px;
  height: 38px;
  flex: none;
  border-radius: 10px;
  background: var(--primary-soft);
  color: var(--primary);
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.04em;
}
.file__info { display: flex; flex-direction: column; min-width: 0; }
.file__name {
  overflow: hidden;
  max-width: 340px;
  color: var(--text);
  font-weight: 600;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.file__meta { color: #94a3b8; font-family: var(--mono); font-size: 10.5px; }
.row-actions { display: flex; align-items: center; justify-content: flex-end; gap: 6px; }

.empty { display: flex; flex-direction: column; align-items: center; gap: 6px; padding: 46px 20px; text-align: center; }
.empty svg { width: 40px; height: 40px; margin-bottom: 6px; color: #cbd5e1; }
.empty__title { color: var(--text); font-size: 14px; font-weight: 600; }
.empty p:last-child { font-size: 12.5px; }

.pagination {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
  padding: 14px 20px;
  border-top: 1px solid var(--border);
  flex-wrap: wrap;
}
.page-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 32px;
  height: 32px;
  padding: 0 10px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  color: var(--text-soft);
  font-size: 12.5px;
  font-weight: 600;
}
.page-btn:hover { border-color: #c7d2fe; color: var(--primary); }
.page-btn.is-active { border-color: transparent; background: var(--primary); color: #fff; }
.page-btn.is-disabled { opacity: 0.45; cursor: default; }

.modal {
  position: fixed;
  inset: 0;
  z-index: 60;
  display: grid;
  place-items: center;
  padding: 20px;
  visibility: hidden;
  opacity: 0;
  transition: opacity 0.18s ease, visibility 0.18s ease;
}
.modal.is-open { visibility: visible; opacity: 1; }
.modal__backdrop {
  position: absolute;
  inset: 0;
  background: rgba(9, 14, 28, 0.55);
  backdrop-filter: blur(3px);
}
.modal__dialog {
  position: relative;
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 560px;
  max-height: calc(100vh - 40px);
  overflow-y: auto;
  padding: 22px;
  border-radius: 16px;
  background: var(--surface);
  box-shadow: var(--shadow-lg);
  transform: translateY(10px) scale(0.985);
  transition: transform 0.18s ease;
}
.modal.is-open .modal__dialog { transform: none; }
.modal__dialog--wide { max-width: 640px; }
.modal__dialog--sm { max-width: 430px; }
.modal__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 18px;
}
.modal__head h2 { font-size: 17px; font-weight: 700; letter-spacing: -0.02em; }
.modal__head p { margin-top: 3px; color: var(--muted); font-size: 12.5px; }
.modal__head-icon {
  display: grid;
  place-items: center;
  width: 42px;
  height: 42px;
  flex: none;
  border-radius: 12px;
  background: var(--danger-soft);
  color: var(--danger);
}
.modal__head-icon svg { width: 21px; height: 21px; }
.modal__foot {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}
.modal__dialog--sm .modal__head { align-items: center; margin-bottom: 14px; }

.dropzone {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  padding: 34px 20px;
  border: 1.5px dashed #cbd5e1;
  border-radius: 13px;
  background: #fafbff;
  text-align: center;
  cursor: pointer;
  outline: none;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.dropzone:hover, .dropzone:focus-visible, .dropzone.is-dragover {
  border-color: #818cf8;
  background: #f5f6ff;
}
.dropzone > svg { width: 34px; height: 34px; margin-bottom: 6px; color: #818cf8; }
.dropzone__title { color: var(--text); font-size: 14px; font-weight: 600; }
.dropzone__hint { color: var(--muted); font-size: 12px; }
.dropzone__hint span { color: var(--primary); font-weight: 600; }

.selected {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-top: 12px;
  padding: 10px 12px;
  border: 1px solid #c7d2fe;
  border-radius: 10px;
  background: var(--primary-soft);
}
.selected > svg { color: var(--primary); }
.selected__name {
  overflow: hidden;
  flex: 1;
  color: #312e81;
  font-size: 13px;
  font-weight: 600;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.selected__size { color: #6366f1; font-size: 11.5px; font-weight: 600; white-space: nowrap; }
.selected .btn-icon { width: 28px; height: 28px; border-color: transparent; background: rgba(255, 255, 255, 0.6); }

.progress { margin-top: 14px; }
.progress__bar { overflow: hidden; height: 8px; border-radius: 999px; background: #e8ecf4; }
.progress__bar > span {
  display: block;
  width: 0;
  height: 100%;
  border-radius: inherit;
  background: linear-gradient(90deg, #6366f1, #8b5cf6);
  transition: width 0.2s ease;
}
.progress.is-processing .progress__bar > span {
  width: 100% !important;
  background: linear-gradient(90deg, #6366f1, #8b5cf6, #6366f1);
  background-size: 200% 100%;
  animation: shimmer 1.1s linear infinite;
}
.progress__text { margin-top: 7px; color: var(--muted); font-size: 12px; }
@keyframes shimmer {
  from { background-position: 200% 0; }
  to { background-position: -200% 0; }
}

.form-error {
  margin-top: 12px;
  padding: 9px 12px;
  border: 1px solid #fecaca;
  border-radius: 9px;
  background: var(--danger-soft);
  color: #991b1b;
  font-size: 12.5px;
}

.detail__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px 20px;
  margin-bottom: 16px;
}
.detail__grid dt {
  color: #8a97ab;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}
.detail__grid dd {
  margin-top: 2px;
  color: var(--text);
  font-size: 13px;
  font-weight: 500;
  word-break: break-word;
}
.detail__secret {
  margin-top: 10px;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface-2);
}
.detail__secret-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 6px;
  color: var(--muted);
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}
.detail__secret code {
  display: block;
  overflow-wrap: anywhere;
  color: #334155;
  font-family: var(--mono);
  font-size: 11.5px;
  line-height: 1.6;
}

.confirm-text { color: var(--text-soft); font-size: 13px; }
.confirm-text strong { color: var(--text); }

.toasts {
  position: fixed;
  right: 20px;
  bottom: 20px;
  z-index: 80;
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: min(360px, calc(100vw - 40px));
}
.toast {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border: 1px solid var(--border);
  border-left: 4px solid var(--primary);
  border-radius: 10px;
  background: var(--surface);
  box-shadow: var(--shadow-md);
  color: var(--text-soft);
  font-size: 13px;
  animation: toast-in 0.22s ease;
}
.toast.is-success { border-left-color: var(--success); }
.toast.is-error { border-left-color: var(--danger); }
.toast.is-leaving { opacity: 0; transform: translateY(6px); transition: opacity 0.2s ease, transform 0.2s ease; }
@keyframes toast-in {
  from { opacity: 0; transform: translateY(10px); }
  to { opacity: 1; transform: none; }
}

@media (max-width: 1080px) {
  .sidebar { width: 232px; }
  .main { padding: 24px 22px 48px; }
}

@media (max-width: 860px) {
  .app { flex-direction: column; }
  .sidebar {
    position: static;
    width: 100%;
    height: auto;
    flex-direction: row;
    align-items: center;
    gap: 16px;
    padding: 12px 16px;
  }
  .brand { padding: 0; }
  .nav { flex-direction: row; align-items: center; }
  .nav__label, .sidebar__kms, .sidebar__footer { display: none; }
  .nav__item { width: auto; }
  .main { padding: 20px 16px 44px; }
  .topbar { flex-direction: column; align-items: flex-start; }
  .topbar__actions { justify-content: flex-start; }
  .search { width: 100%; min-width: 0; }
  .detail__grid { grid-template-columns: 1fr; }
}

@media (max-width: 560px) {
  .nav__item span { display: none; }
  .nav__item { padding: 10px; }
  .brand__text small { display: none; }
  .stat { padding: 15px; }
  .stat__value { font-size: 20px; }
  .modal__dialog { padding: 18px; }
}
"""

SCRIPTS = """
(function () {
  'use strict';

  var toasts = document.getElementById('toasts');

  function toast(message, type) {
    if (!toasts) return;
    var el = document.createElement('div');
    el.className = 'toast is-' + (type || 'info');
    el.textContent = message;
    toasts.appendChild(el);
    window.setTimeout(function () {
      el.classList.add('is-leaving');
      window.setTimeout(function () { el.remove(); }, 220);
    }, 3800);
  }

  var uploadModal = document.getElementById('uploadModal');
  var detailModal = document.getElementById('detailModal');
  var deleteModal = document.getElementById('deleteModal');

  function openModal(modal) {
    if (!modal) return;
    modal.classList.add('is-open');
    modal.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
  }

  function closeModal(modal) {
    if (!modal) return;
    modal.classList.remove('is-open');
    modal.setAttribute('aria-hidden', 'true');
    document.body.style.overflow = '';
  }

  var uploading = false;

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined) return '—';
    if (bytes < 1024) return bytes + ' B';
    var units = ['KB', 'MB', 'GB', 'TB'];
    var value = bytes / 1024;
    var index = 0;
    while (value >= 1024 && index < units.length - 1) {
      value = value / 1024;
      index = index + 1;
    }
    return (value >= 10 ? value.toFixed(0) : value.toFixed(1)) + ' ' + units[index];
  }

  /* ---------- KMS status ---------- */
  var kmsPill = document.querySelector('[data-kms-pill]');
  var kmsText = document.querySelector('[data-kms-text]');
  var kmsValue = document.querySelector('[data-kms-value]');
  var kmsDot = document.querySelector('[data-kms-dot]');

  function setKms(ok, latency) {
    var label = ok ? 'KMS Terhubung' : 'KMS Terputus';
    if (kmsPill) {
      kmsPill.textContent = latency !== null && latency !== undefined
        ? label + ' · ' + latency + ' ms'
        : label;
      kmsPill.className = 'pill ' + (ok ? 'pill--ok' : 'pill--bad');
    }
    if (kmsText) kmsText.textContent = ok ? 'Terhubung' : 'Tidak terjangkau';
    if (kmsValue) {
      kmsValue.textContent = ok ? 'Terhubung' : 'Terputus';
      kmsValue.className = 'stat__value ' + (ok ? 'is-ok' : 'is-bad');
    }
    if (kmsDot) kmsDot.className = 'dot ' + (ok ? 'is-ok' : 'is-bad');
  }

  function refreshKms() {
    fetch('/api/kms/status', { headers: { Accept: 'application/json' }, cache: 'no-store' })
      .then(function (response) { return response.json(); })
      .then(function (data) { setKms(!!data.ok, data.latency_ms); })
      .catch(function () { setKms(false, null); });
  }

  refreshKms();
  window.setInterval(refreshKms, 15000);

  /* ---------- Modal orchestration ---------- */
  document.addEventListener('click', function (event) {
    var closer = event.target.closest('[data-close-modal]');
    if (closer) {
      closeModal(closer.closest('.modal'));
      return;
    }
    var opener = event.target.closest('[data-open-upload]');
    if (opener) {
      if (!uploading) resetUpload();
      openModal(uploadModal);
    }
  });

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') {
      var open = document.querySelectorAll('.modal.is-open');
      for (var i = 0; i < open.length; i += 1) closeModal(open[i]);
    }
  });

  /* ---------- Upload ---------- */
  var uploadForm = document.getElementById('uploadForm');
  var dropzone = document.getElementById('dropzone');
  var fileInput = document.getElementById('fileInput');
  var selectedBox = document.getElementById('selectedFile');
  var selectedName = selectedBox.querySelector('.selected__name');
  var selectedSize = selectedBox.querySelector('.selected__size');
  var clearFile = document.getElementById('clearFile');
  var uploadSubmit = document.getElementById('uploadSubmit');
  var progress = document.getElementById('uploadProgress');
  var progressBar = document.getElementById('progressBar');
  var progressText = document.getElementById('progressText');
  var uploadError = document.getElementById('uploadError');

  function resetUpload() {
    fileInput.value = '';
    selectedBox.hidden = true;
    selectedName.textContent = '';
    selectedSize.textContent = '';
    uploadSubmit.disabled = true;
    progress.hidden = true;
    progress.classList.remove('is-processing');
    progressBar.style.width = '0%';
    progressText.textContent = 'Menyiapkan…';
    uploadError.hidden = true;
    uploadError.textContent = '';
  }

  function chooseFile(file) {
    if (!file) return;
    try {
      var transfer = new DataTransfer();
      transfer.items.add(file);
      fileInput.files = transfer.files;
    } catch (error) {
      return;
    }
    selectedBox.hidden = false;
    selectedName.textContent = file.name;
    selectedSize.textContent = fmtBytes(file.size);
    uploadSubmit.disabled = false;
    uploadError.hidden = true;
  }

  dropzone.addEventListener('click', function () { fileInput.click(); });
  dropzone.addEventListener('keydown', function (event) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener('change', function () {
    if (fileInput.files.length) chooseFile(fileInput.files[0]);
  });
  ['dragenter', 'dragover'].forEach(function (name) {
    dropzone.addEventListener(name, function (event) {
      event.preventDefault();
      dropzone.classList.add('is-dragover');
    });
  });
  ['dragleave', 'drop'].forEach(function (name) {
    dropzone.addEventListener(name, function (event) {
      event.preventDefault();
      dropzone.classList.remove('is-dragover');
    });
  });
  dropzone.addEventListener('drop', function (event) {
    if (event.dataTransfer && event.dataTransfer.files.length) {
      chooseFile(event.dataTransfer.files[0]);
    }
  });
  clearFile.addEventListener('click', resetUpload);

  uploadForm.addEventListener('submit', function (event) {
    event.preventDefault();
    if (!fileInput.files.length) return;

    uploading = true;
    uploadSubmit.disabled = true;
    uploadError.hidden = true;
    progress.hidden = false;
    progress.classList.remove('is-processing');
    progressBar.style.width = '0%';
    progressText.textContent = 'Menyiapkan unggahan…';

    var payload = fileInput.files[0];

    var xhr = new XMLHttpRequest();
    xhr.open('POST', uploadForm.action, true);
    xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-Filename', encodeURIComponent(payload.name));

    xhr.upload.addEventListener('progress', function (progressEvent) {
      if (!progressEvent.lengthComputable) return;
      var percent = Math.round((progressEvent.loaded / progressEvent.total) * 100);
      progressBar.style.width = percent + '%';
      progressText.textContent = 'Mengunggah ' + percent + '%';
      if (percent >= 100) {
        progress.classList.add('is-processing');
        progressText.textContent = 'Mengenkripsi & menyimpan di server…';
      }
    });

    xhr.addEventListener('load', function () {
      uploading = false;
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (error) { data = null; }
      if (xhr.status >= 200 && xhr.status < 300 && data && data.ok) {
        progress.classList.remove('is-processing');
        progressBar.style.width = '100%';
        progressText.textContent = 'Selesai — dokumen terenkripsi.';
        toast('"' + data.filename + '" berhasil diunggah dan dienkripsi.', 'success');
        window.setTimeout(function () { window.location.reload(); }, 650);
      } else {
        var message = data && data.error
          ? data.error
          : 'Gagal mengunggah berkas (HTTP ' + xhr.status + ').';
        progress.hidden = true;
        progress.classList.remove('is-processing');
        uploadError.textContent = message;
        uploadError.hidden = false;
        uploadSubmit.disabled = false;
        toast(message, 'error');
      }
    });

    xhr.addEventListener('error', function () {
      uploading = false;
      progress.hidden = true;
      progress.classList.remove('is-processing');
      uploadError.textContent = 'Tidak dapat menghubungi server.';
      uploadError.hidden = false;
      uploadSubmit.disabled = false;
      toast('Tidak dapat menghubungi server.', 'error');
    });

    xhr.send(payload);
  });

  /* ---------- Detail ---------- */
  var detailDownload = document.getElementById('detailDownload');
  var detailSubtitle = document.getElementById('detailSubtitle');

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-detail]');
    if (!button) return;

    var id = button.getAttribute('data-detail');
    fetch('/api/files/' + id, { headers: { Accept: 'application/json' } })
      .then(function (response) {
        if (!response.ok) throw new Error('Dokumen tidak ditemukan.');
        return response.json();
      })
      .then(function (data) {
        var file = data.file;

        function setField(name, value) {
          var node = detailModal.querySelector('[data-field="' + name + '"]');
          if (node) node.textContent = value === null || value === undefined ? '—' : value;
        }

        setField('filename', file.filename);
        setField('id', '#' + file.id);
        setField('size', fmtBytes(file.size_bytes));
        setField('upload_time', file.upload_time);
        setField('download_count', file.download_count);
        setField('encrypted_dek', file.encrypted_dek);
        setField('nonce_kek', file.nonce_kek);
        setField('filepath', file.filepath);

        detailDownload.href = file.download_url;
        detailSubtitle.textContent = file.filename;
        openModal(detailModal);
      })
      .catch(function (error) {
        toast(error.message || 'Gagal memuat detail dokumen.', 'error');
      });
  });

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-copy]');
    if (!button) return;
    var field = button.getAttribute('data-copy');
    var node = detailModal.querySelector('[data-field="' + field + '"]');
    if (!node) return;
    var text = node.textContent;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text)
        .then(function () { toast('Disalin ke clipboard.', 'success'); })
        .catch(function () { toast('Gagal menyalin.', 'error'); });
    } else {
      toast('Clipboard tidak tersedia pada peramban ini.', 'error');
    }
  });

  /* ---------- Hapus ---------- */
  var deleteName = document.getElementById('deleteFileName');
  var deleteConfirm = document.getElementById('deleteConfirm');
  var deleteError = document.getElementById('deleteError');
  var pendingDelete = null;

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-delete]');
    if (!button) return;
    pendingDelete = button.getAttribute('data-delete');
    deleteName.textContent = button.getAttribute('data-name');
    deleteError.hidden = true;
    deleteConfirm.disabled = false;
    deleteConfirm.textContent = 'Hapus Permanen';
    openModal(deleteModal);
  });

  deleteConfirm.addEventListener('click', function () {
    if (!pendingDelete) return;

    deleteConfirm.disabled = true;
    deleteConfirm.textContent = 'Menghapus…';
    deleteError.hidden = true;

    fetch('/delete/' + pendingDelete, {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Accept: 'application/json' }
    })
      .then(function (response) {
        return response.json().then(function (data) {
          return { ok: response.ok, data: data };
        });
      })
      .then(function (result) {
        if (!result.ok || !result.data.ok) {
          throw new Error(result.data.error || 'Gagal menghapus dokumen.');
        }
        toast('Dokumen berhasil dihapus.', 'success');
        window.setTimeout(function () { window.location.reload(); }, 500);
      })
      .catch(function (error) {
        deleteError.textContent = error.message || 'Gagal menghapus dokumen.';
        deleteError.hidden = false;
        deleteConfirm.disabled = false;
        deleteConfirm.textContent = 'Hapus Permanen';
      });
  });
})();
"""

PAGE_TEMPLATE = """
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Dasbor · ArsipAman Admin</title>
  <style>{{ styles|safe }}</style>
</head>
<body>
  <div class="app">
    <aside class="sidebar">
      <a class="brand" href="{{ url_for('dashboard') }}">
        <span class="brand__logo">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="4" y="10" width="16" height="11" rx="2"></rect>
            <path d="M8 10V7a4 4 0 0 1 8 0v3"></path>
          </svg>
        </span>
        <span class="brand__text">
          <strong>ArsipAman</strong>
          <small>Envelope Encryption</small>
        </span>
      </a>

      <nav class="nav" aria-label="Navigasi utama">
        <p class="nav__label">Menu</p>
        <a class="nav__item is-active" href="{{ url_for('dashboard') }}">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="3" width="7" height="9" rx="1.5"></rect>
            <rect x="14" y="3" width="7" height="5" rx="1.5"></rect>
            <rect x="14" y="12" width="7" height="9" rx="1.5"></rect>
            <rect x="3" y="16" width="7" height="5" rx="1.5"></rect>
          </svg>
          <span>Dasbor</span>
        </a>
        <button class="nav__item" type="button" data-open-upload>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 16V4"></path>
            <path d="m6 10 6-6 6 6"></path>
            <path d="M4 20h16"></path>
          </svg>
          <span>Unggah Dokumen</span>
        </button>
      </nav>

      <div class="sidebar__kms">
        <p class="nav__label">Key Management Service</p>
        <div class="kms-card">
          <div class="kms-card__row">
            <span class="dot" data-kms-dot></span>
            <span data-kms-text>Memeriksa…</span>
          </div>
          <code class="kms-card__url">{{ kms_url }}</code>
          <small>DEK dibungkus KEK pada layanan terpisah</small>
        </div>
      </div>

      <div class="sidebar__footer">
        <span>AES-256-GCM</span>
        <span>v2.0</span>
      </div>
    </aside>

    <main class="main">
      <header class="topbar">
        <div class="topbar__titles">
          <h1>Dasbor Administrasi</h1>
          <p>Kelola dokumen terenkripsi dengan envelope encryption berbasis KMS.</p>
        </div>
        <div class="topbar__actions">
          <span class="pill pill--muted" data-kms-pill>KMS: memeriksa…</span>
          <button class="btn btn-ghost" type="button" onclick="window.location.reload()" title="Muat ulang data">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M21 12a9 9 0 1 1-2.64-6.36"></path>
              <path d="M21 3v6h-6"></path>
            </svg>
            Muat Ulang
          </button>
          <button class="btn btn-primary" type="button" data-open-upload>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 16V4"></path>
              <path d="m6 10 6-6 6 6"></path>
              <path d="M4 20h16"></path>
            </svg>
            Unggah Dokumen
          </button>
        </div>
      </header>

      {% with messages = get_flashed_messages(with_categories=true) %}
        {% if messages %}
          <div class="flashes">
            {% for category, message in messages %}
              <div class="flash flash--{{ category }}">{{ message }}</div>
            {% endfor %}
          </div>
        {% endif %}
      {% endwith %}

      <section class="stats" aria-label="Ringkasan">
        <article class="stat">
          <span class="stat__icon stat__icon--indigo">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
              <path d="M14 2v6h6"></path>
            </svg>
          </span>
          <div>
            <p class="stat__label">Total Dokumen</p>
            <p class="stat__value">{{ stats.total_files }}</p>
            <p class="stat__hint">berkas terenkripsi</p>
          </div>
        </article>

        <article class="stat">
          <span class="stat__icon stat__icon--sky">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <ellipse cx="12" cy="5" rx="8" ry="3"></ellipse>
              <path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5"></path>
              <path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3"></path>
            </svg>
          </span>
          <div>
            <p class="stat__label">Total Ukuran</p>
            <p class="stat__value">{{ stats.total_bytes | filesizeformat }}</p>
            <p class="stat__hint">berkas tersimpan</p>
          </div>
        </article>

        <article class="stat">
          <span class="stat__icon stat__icon--emerald">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 3v12"></path>
              <path d="m7 10 5 5 5-5"></path>
              <path d="M4 21h16"></path>
            </svg>
          </span>
          <div>
            <p class="stat__label">Total Unduhan</p>
            <p class="stat__value">{{ stats.total_downloads }}</p>
            <p class="stat__hint">didekripsi &amp; diunduh</p>
          </div>
        </article>

        <article class="stat">
          <span class="stat__icon stat__icon--amber">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
              <path d="m9 12 2 2 4-4"></path>
            </svg>
          </span>
          <div>
            <p class="stat__label">Status KMS</p>
            <p class="stat__value" data-kms-value>—</p>
            <p class="stat__hint">{{ kms_url }}</p>
          </div>
        </article>
      </section>

      <section class="panel">
        <div class="panel__head">
          <div>
            <h2>Dokumen</h2>
            <p class="muted">
              {{ pagination.total }} berkas{% if q %} cocok dengan “{{ q }}”{% endif %}
              {% if stats.last_upload %}· unggahan terakhir {{ stats.last_upload | dt }}{% endif %}
            </p>
          </div>
          <form class="search" method="get" action="{{ url_for('dashboard') }}" role="search">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="11" cy="11" r="7"></circle>
              <path d="m21 21-4.3-4.3"></path>
            </svg>
            <input type="search" name="q" value="{{ q }}" placeholder="Cari nama dokumen…" aria-label="Cari dokumen">
            {% if q %}<a class="search__clear" href="{{ url_for('dashboard') }}" aria-label="Hapus pencarian">×</a>{% endif %}
          </form>
        </div>

        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Dokumen</th>
                <th>Ukuran</th>
                <th>Diunggah</th>
                <th class="is-center">Unduhan</th>
                <th class="is-right">Aksi</th>
              </tr>
            </thead>
            <tbody>
              {% for row in files %}
                <tr>
                  <td>
                    <div class="file">
                      <span class="file__ext">{{ row['filename'] | ext }}</span>
                      <div class="file__info">
                        <span class="file__name" title="{{ row['filename'] }}">{{ row['filename'] }}</span>
                        <span class="file__meta">ID #{{ row['id'] }} · AES-256-GCM</span>
                      </div>
                    </div>
                  </td>
                  <td>{{ (row['size_bytes'] or 0) | filesizeformat }}</td>
                  <td class="nowrap">{{ row['upload_time'] | dt }}</td>
                  <td class="is-center">{{ row['download_count'] }}</td>
                  <td>
                    <div class="row-actions">
                      <button class="btn btn-icon" type="button" data-detail="{{ row['id'] }}" title="Lihat detail" aria-label="Lihat detail {{ row['filename'] }}">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                          <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"></path>
                          <circle cx="12" cy="12" r="3"></circle>
                        </svg>
                      </button>
                      <a class="btn btn-icon" href="{{ url_for('download', file_id=row['id']) }}" title="Dekripsi &amp; unduh" aria-label="Dekripsi dan unduh {{ row['filename'] }}">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                          <path d="M12 3v12"></path>
                          <path d="m7 10 5 5 5-5"></path>
                          <path d="M4 21h16"></path>
                        </svg>
                      </a>
                      <button class="btn btn-icon btn-icon--danger" type="button" data-delete="{{ row['id'] }}" data-name="{{ row['filename'] }}" title="Hapus dokumen" aria-label="Hapus {{ row['filename'] }}">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                          <path d="M3 6h18"></path>
                          <path d="M8 6V4h8v2"></path>
                          <path d="M19 6l-1 15H6L5 6"></path>
                          <path d="M10 11v6M14 11v6"></path>
                        </svg>
                      </button>
                    </div>
                  </td>
                </tr>
              {% else %}
                <tr>
                  <td colspan="5">
                    <div class="empty">
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
                        <path d="M14 2v6h6"></path>
                      </svg>
                      <p class="empty__title">
                        {% if q %}Tidak ada dokumen yang cocok{% else %}Belum ada dokumen{% endif %}
                      </p>
                      <p class="muted">
                        {% if q %}Coba kata kunci lain atau <a href="{{ url_for('dashboard') }}">reset pencarian</a>.
                        {% else %}Unggah berkas pertama untuk mulai mengenkripsinya.{% endif %}
                      </p>
                    </div>
                  </td>
                </tr>
              {% endfor %}
            </tbody>
          </table>
        </div>

        {% if pagination.pages > 1 %}
          <nav class="pagination" aria-label="Navigasi halaman">
            {% if pagination.page > 1 %}
              <a class="page-btn" href="{{ url_for('dashboard', q=q or None, page=pagination.page - 1) }}">‹ Sebelumnya</a>
            {% else %}
              <span class="page-btn is-disabled">‹ Sebelumnya</span>
            {% endif %}

            {% for p in pagination.window %}
              <a class="page-btn {% if p == pagination.page %}is-active{% endif %}" href="{{ url_for('dashboard', q=q or None, page=p) }}">{{ p }}</a>
            {% endfor %}

            {% if pagination.page < pagination.pages %}
              <a class="page-btn" href="{{ url_for('dashboard', q=q or None, page=pagination.page + 1) }}">Berikutnya ›</a>
            {% else %}
              <span class="page-btn is-disabled">Berikutnya ›</span>
            {% endif %}
          </nav>
        {% endif %}
      </section>
    </main>
  </div>

  <div class="modal" id="uploadModal" aria-hidden="true">
    <div class="modal__backdrop" data-close-modal></div>
    <div class="modal__dialog" role="dialog" aria-modal="true" aria-labelledby="uploadTitle">
      <div class="modal__head">
        <div>
          <h2 id="uploadTitle">Unggah &amp; Enkripsi Dokumen</h2>
          <p>Berkas dienkripsi AES-256-GCM sebelum disimpan.</p>
        </div>
        <button class="btn btn-icon" type="button" data-close-modal aria-label="Tutup">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"></path></svg>
        </button>
      </div>

      <form id="uploadForm" method="post" action="{{ url_for('upload') }}">
        <div class="dropzone" id="dropzone" tabindex="0" role="button" aria-label="Pilih berkas untuk diunggah">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 16V4"></path>
            <path d="m6 10 6-6 6 6"></path>
            <path d="M4 20h16"></path>
          </svg>
          <p class="dropzone__title">Tarik berkas ke sini</p>
          <p class="dropzone__hint">atau <span>pilih dari perangkat</span> · maksimum {{ max_upload_mb }} MB</p>
          <input type="file" name="file" id="fileInput" hidden>
        </div>

        <div class="selected" id="selectedFile" hidden>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
            <path d="M14 2v6h6"></path>
          </svg>
          <span class="selected__name"></span>
          <span class="selected__size"></span>
          <button class="btn btn-icon" type="button" id="clearFile" aria-label="Batalkan pilihan berkas">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"></path></svg>
          </button>
        </div>

        <div class="progress" id="uploadProgress" hidden>
          <div class="progress__bar"><span id="progressBar"></span></div>
          <p class="progress__text" id="progressText">Menyiapkan…</p>
        </div>

        <p class="form-error" id="uploadError" hidden></p>

        <div class="modal__foot">
          <button class="btn btn-ghost" type="button" data-close-modal>Batal</button>
          <button class="btn btn-primary" type="submit" id="uploadSubmit" disabled>Unggah &amp; Enkripsi</button>
        </div>
      </form>
    </div>
  </div>

  <div class="modal" id="detailModal" aria-hidden="true">
    <div class="modal__backdrop" data-close-modal></div>
    <div class="modal__dialog modal__dialog--wide" role="dialog" aria-modal="true" aria-labelledby="detailTitle">
      <div class="modal__head">
        <div>
          <h2 id="detailTitle">Detail Dokumen</h2>
          <p id="detailSubtitle" class="muted">&nbsp;</p>
        </div>
        <button class="btn btn-icon" type="button" data-close-modal aria-label="Tutup">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"></path></svg>
        </button>
      </div>

      <div class="detail">
        <dl class="detail__grid">
          <div><dt>Nama Berkas</dt><dd data-field="filename">—</dd></div>
          <div><dt>ID Dokumen</dt><dd data-field="id">—</dd></div>
          <div><dt>Ukuran Plaintext</dt><dd data-field="size">—</dd></div>
          <div><dt>Waktu Unggah</dt><dd data-field="upload_time">—</dd></div>
          <div><dt>Jumlah Unduhan</dt><dd data-field="download_count">—</dd></div>
          <div><dt>Algoritma</dt><dd>AES-256-GCM (per chunk)</dd></div>
        </dl>

        <div class="detail__secret">
          <div class="detail__secret-head">
            <span>Encrypted DEK</span>
            <button class="btn btn-mini" type="button" data-copy="encrypted_dek">Salin</button>
          </div>
          <code data-field="encrypted_dek">—</code>
        </div>

        <div class="detail__secret">
          <div class="detail__secret-head">
            <span>Nonce KEK</span>
            <button class="btn btn-mini" type="button" data-copy="nonce_kek">Salin</button>
          </div>
          <code data-field="nonce_kek">—</code>
        </div>

        <div class="detail__secret">
          <div class="detail__secret-head"><span>Path Ciphertext</span></div>
          <code data-field="filepath">—</code>
        </div>
      </div>

      <div class="modal__foot">
        <button class="btn btn-ghost" type="button" data-close-modal>Tutup</button>
        <a class="btn btn-primary" id="detailDownload" href="#">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 3v12"></path>
            <path d="m7 10 5 5 5-5"></path>
            <path d="M4 21h16"></path>
          </svg>
          Dekripsi &amp; Unduh
        </a>
      </div>
    </div>
  </div>

  <div class="modal" id="deleteModal" aria-hidden="true">
    <div class="modal__backdrop" data-close-modal></div>
    <div class="modal__dialog modal__dialog--sm" role="dialog" aria-modal="true" aria-labelledby="deleteTitle">
      <div class="modal__head">
        <div class="modal__head-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 9v4"></path>
            <path d="M12 17h.01"></path>
            <path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"></path>
          </svg>
        </div>
        <div>
          <h2 id="deleteTitle">Hapus dokumen?</h2>
          <p>Tindakan ini permanen dan tidak dapat dibatalkan.</p>
        </div>
      </div>
      <p class="confirm-text">Ciphertext <strong id="deleteFileName">—</strong> beserta metadatanya akan dihapus dari server.</p>
      <p class="form-error" id="deleteError" hidden></p>
      <div class="modal__foot">
        <button class="btn btn-ghost" type="button" data-close-modal>Batal</button>
        <button class="btn btn-danger" type="button" id="deleteConfirm">Hapus Permanen</button>
      </div>
    </div>
  </div>

  <div class="toasts" id="toasts" aria-live="polite"></div>
  <script>{{ scripts|safe }}</script>
</body>
</html>
"""


init_db()

if __name__ == '__main__':
    app.run(
        host=os.getenv('HOST', '127.0.0.1'),
        port=int(os.getenv('PORT', '5000')),
        debug=os.getenv('FLASK_DEBUG', '0') == '1',
    )
