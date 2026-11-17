import os
import base64
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)

# [DECOUPLED KEY MANAGEMENT]
# Master Key (KEK) dibuat dan disimpan HANYA di memori KMS.
# Jika web server utama diretas, KEK ini tetap aman karena berada di aplikasi berbeda.
KEK_MASTER_KEY = AESGCM.generate_key(bit_length=256)
kms_cipher = AESGCM(KEK_MASTER_KEY)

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
        'nonce_kek': base64.b64encode(nonce).decode('utf-8')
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
    app.run(debug=True, port=5001)