import base64
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

app = Flask(__name__)

# [DECOUPLED KEY MANAGEMENT]
# Master Key (KEK) dibuat dan disimpan HANYA di memori KMS.
# Jika web server utama diretas, KEK ini tetap aman karena berada di aplikasi berbeda.
KEK_MASTER_KEY = AESGCM.generate_key(bit_length=256)
kms_cipher = AESGCM(KEK_MASTER_KEY)

# [AUTENTIKASI KMS]
# Setiap permintaan pembungkus/pembuka DEK wajib membawa token yang sama.
# KMS menolak start bila token tidak disediakan, agar tidak pernah berjalan terbuka.
KMS_TOKEN = os.getenv('KMS_TOKEN', '')
if len(KMS_TOKEN) < 32:
    raise SystemExit(
        'KMS_TOKEN wajib diisi minimal 32 karakter: '
        'KMS_TOKEN=$(python3 -c "import secrets; print(secrets.token_hex(32))") python3 kms.py'
    )


@app.before_request
def wajib_token():
    if request.endpoint == 'health':
        return None
    otorisasi = request.headers.get('Authorization', '')
    if not hmac.compare_digest(otorisasi, f'Bearer {KMS_TOKEN}'):
        return jsonify({'error': 'Token KMS tidak sah'}), 401
    return None


@app.route('/kms/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'service': 'kms', 'kek_loaded': True})


@app.route('/kms/encrypt-dek', methods=['POST'])
def encrypt_dek():
    # Menerima DEK (Data Encryption Key) mentah dari web server
    data = request.json
    raw_dek = base64.b64decode(data['dek'])

    # [ENVELOPE ENCRYPTION] - Membungkus DEK dengan KEK
    nonce = os.urandom(12)
    encrypted_dek = kms_cipher.encrypt(nonce, raw_dek, None)

    return jsonify({
        'encrypted_dek': base64.b64encode(encrypted_dek).decode('utf-8'),
        'nonce_kek': base64.b64encode(nonce).decode('utf-8'),
    })


@app.route('/kms/decrypt-dek', methods=['POST'])
def decrypt_dek():
    # Menerima DEK terbungkus dari web server untuk dibuka
    data = request.json
    encrypted_dek = base64.b64decode(data['encrypted_dek'])
    nonce_kek = base64.b64decode(data['nonce_kek'])

    try:
        # Membuka bungkus DEK menggunakan KEK
        raw_dek = kms_cipher.decrypt(nonce_kek, encrypted_dek, None)
        return jsonify({'dek': base64.b64encode(raw_dek).decode('utf-8')})
    except Exception:
        return jsonify({'error': 'Akses KEK Ditolak atau Data Rusak'}), 403


if __name__ == '__main__':
    # KMS berjalan di port 5001
    app.run(debug=False, port=5001)
