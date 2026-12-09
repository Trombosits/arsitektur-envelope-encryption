#!/usr/bin/env python3
"""Benchmark performa arsitektur enkripsi (variabel X1, X2 -> Y1, Y2, Y3).

Skenario:
  usulan       : In-Memory Chunked-Streaming + Envelope Encryption
  konvensional : In-Memory Buffering + Envelope Encryption

Metrik per iterasi:
  - Peak Memory Footprint (RSS proses, MB)
  - Latensi enkripsi, dekripsi, dan total (detik)
  - Throughput (MB/detik)
  - Integritas SHA-256 (berkas asli vs hasil dekripsi)
  - Residu plaintext (scan direktori kerja)

Reliabilitas mengikuti proposal: 30 iterasi, CV <= 5%, tanpa crash/OOM.
Setiap iterasi berjalan pada proses terpisah agar peak RSS terisolasi.

Contoh:
  python3 pengujian/benchmark_arsitektur.py --sizes 5 10 --iterations 2
  python3 pengujian/benchmark_arsitektur.py --iterations 30
  python3 pengujian/benchmark_arsitektur.py --kms-url http://127.0.0.1:5001
"""

import argparse
import csv
import hashlib
import json
import multiprocessing as mp
import os
import resource
import shutil
import sys
import time
import traceback
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DEFAULT_DUMMY_DIR,
    MiB,
    available_ram_mb,
    cuplikan_awal,
    daftar_ukuran_tersedia,
    descriptive,
    free_port,
    peak_rss_mb,
    reset_peak_rss,
    resolve_dummy,
    scan_residu_plaintext,
    sha256_file,
    siapkan_workspace,
    size_label,
    start_kms,
    start_web,
)

SKENARIO_MODUL = {
    'usulan': 'dummy_web',
    'konvensional': 'dummy_web_konvensional',
}

UKURAN_BAWAAN = [10, 50, 100, 500, 1024]
CV_THRESHOLD = 5.0
SKENARIO = ['usulan', 'konvensional']

# Metrik yang diperiksa reliabilitasnya lewat koefisien variasi (CV) antar-iterasi.
CV_METRIK = [
    ('latensi_enkripsi_cv_pct', 'latensi enkripsi'),
    ('latensi_dekripsi_cv_pct', 'latensi dekripsi'),
    ('latensi_total_cv_pct', 'latensi total'),
    ('peak_memori_cv_pct', 'peak memori'),
    ('throughput_cv_pct', 'throughput total'),
    ('throughput_enkripsi_cv_pct', 'throughput enkripsi'),
    ('throughput_dekripsi_cv_pct', 'throughput dekripsi'),
]


# ==========================================
# 1. PIPELINE ENKRIPSI (DIJALANKAN DI WORKER)
# ==========================================
def _kms_headers():
    token = os.getenv('KMS_TOKEN')
    return {'Authorization': f'Bearer {token}'} if token else {}


def _wrap_dek(dek, kms_url, kek_cipher):
    if kms_url:
        import base64

        import requests

        response = requests.post(
            f'{kms_url.rstrip("/")}/kms/encrypt-dek',
            json={'dek': base64.b64encode(dek).decode('ascii')},
            headers=_kms_headers(),
            timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
        return payload['encrypted_dek'], payload['nonce_kek']

    nonce = os.urandom(12)
    wrapped = kek_cipher.encrypt(nonce, dek, None)
    return wrapped.hex(), nonce.hex()


def _unwrap_dek(terbungkus, nonce_hex, kms_url, kek_cipher):
    if kms_url:
        import base64

        import requests

        response = requests.post(
            f'{kms_url.rstrip("/")}/kms/decrypt-dek',
            json={'encrypted_dek': terbungkus, 'nonce_kek': nonce_hex},
            headers=_kms_headers(),
            timeout=30,
        )
        response.raise_for_status()
        return base64.b64decode(response.json()['dek'])

    return kek_cipher.decrypt(bytes.fromhex(nonce_hex), bytes.fromhex(terbungkus), None)


def jalankan_chunked(sumber, cipher_path, chunk_size, kms_url, kek_cipher):
    dek = AESGCM.generate_key(bit_length=256)
    mulai = time.perf_counter()
    terbungkus, nonce_kek = _wrap_dek(dek, kms_url, kek_cipher)
    cipher = AESGCM(dek)

    with open(sumber, 'rb') as masuk, open(cipher_path, 'wb') as keluar:
        while True:
            potong = masuk.read(chunk_size)
            if not potong:
                break
            nonce = os.urandom(12)
            keluar.write(nonce + cipher.encrypt(nonce, potong, None))
    selesai_enkripsi = time.perf_counter()

    dek = _unwrap_dek(terbungkus, nonce_kek, kms_url, kek_cipher)
    cipher = AESGCM(dek)
    digest = hashlib.sha256()
    ukuran_chunk_terenkripsi = chunk_size + 12 + 16
    with open(cipher_path, 'rb') as masuk:
        while True:
            blob = masuk.read(ukuran_chunk_terenkripsi)
            if not blob:
                break
            plaintext = cipher.decrypt(blob[:12], blob[12:], None)
            digest.update(plaintext)
    selesai = time.perf_counter()

    return {
        'encrypt_s': selesai_enkripsi - mulai,
        'decrypt_s': selesai - selesai_enkripsi,
        'total_s': selesai - mulai,
        'digest': digest.hexdigest(),
    }


def jalankan_inmemory(sumber, cipher_path, chunk_size, kms_url, kek_cipher):
    dek = AESGCM.generate_key(bit_length=256)
    mulai = time.perf_counter()
    terbungkus, nonce_kek = _wrap_dek(dek, kms_url, kek_cipher)
    cipher = AESGCM(dek)

    with open(sumber, 'rb') as masuk:
        plaintext = masuk.read()
    nonce = os.urandom(12)
    ciphertext = cipher.encrypt(nonce, plaintext, None)
    with open(cipher_path, 'wb') as keluar:
        keluar.write(nonce)
        keluar.write(ciphertext)
    del plaintext
    del ciphertext
    selesai_enkripsi = time.perf_counter()

    dek = _unwrap_dek(terbungkus, nonce_kek, kms_url, kek_cipher)
    cipher = AESGCM(dek)
    with open(cipher_path, 'rb') as masuk:
        blob = masuk.read()
    dekripsi = cipher.decrypt(blob[:12], blob[12:], None)
    del blob
    digest = hashlib.sha256(dekripsi).hexdigest()
    selesai = time.perf_counter()

    return {
        'encrypt_s': selesai_enkripsi - mulai,
        'decrypt_s': selesai - selesai_enkripsi,
        'total_s': selesai - mulai,
        'digest': digest,
    }


# ==========================================
# 2. MODE END-TO-END (HTTP ke aplikasi asli)
# ==========================================
def _unggah_http(port, path, nama):
    import requests

    with open(path, 'rb') as handle:
        return requests.post(
            f'http://127.0.0.1:{port}/upload',
            data=handle,
            headers={
                'X-Requested-With': 'XMLHttpRequest',
                'X-Filename': quote(nama),
                'Content-Type': 'application/octet-stream',
            },
            timeout=1800,
        )


def _unduh_http(port, file_id):
    """Unduh hasil dekripsi sambil menghitung SHA-256 (tanpa menulis plaintext ke disk)."""
    import hashlib

    import requests

    sha = hashlib.sha256()
    total = 0
    with requests.get(
        f'http://127.0.0.1:{port}/download/{file_id}', stream=True, timeout=1800
    ) as resp:
        resp.raise_for_status()
        for potong in resp.iter_content(chunk_size=MiB):
            if potong:
                sha.update(potong)
                total += len(potong)
    return sha.hexdigest(), total


def _jalankan_end_to_end(args, workspace, fixture, scenario, iteration, kms_url,
                         rlimit_mb, timeout, kms_token=None):
    module = SKENARIO_MODUL[scenario]
    web_tmp = workspace['tmp'] / f'{scenario}_{iteration}'
    web_uploads = workspace['uploads'] / f'{scenario}_{iteration}'
    db_file = workspace['root'] / f'uji_{scenario}_{iteration}.db'
    log_path = workspace['logs'] / f'{scenario}_{iteration}.log'
    for path in (web_tmp, web_uploads):
        shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True, exist_ok=True)
    db_file.unlink(missing_ok=True)

    port = free_port()
    try:
        web = start_web(
            port, log_path, kms_url, web_tmp, web_uploads, db_file,
            app_module=module, rlimit_mb=rlimit_mb, kms_token=kms_token,
        )
    except RuntimeError as exc:
        catatan = str(exc)
        status = 'oom' if 'MemoryError' in catatan else 'crash'
        return {'status': status, 'error': catatan.splitlines()[0][:300]}

    try:
        reset_peak_rss(web.pid)
        baseline = peak_rss_mb(web.pid) or 0.0

        nama = f'bench-{scenario}-{os.urandom(6).hex()}{fixture["path"].suffix}'
        mulai = time.perf_counter()
        respon = _unggah_http(port, fixture['path'], nama)
        selesai_unggah = time.perf_counter()
        if respon.status_code != 200:
            raise RuntimeError(
                f'Unggah gagal (HTTP {respon.status_code}): {respon.text[:200]}'
            )
        file_id = respon.json()['id']

        digest, total_dekripsi = _unduh_http(port, file_id)
        selesai = time.perf_counter()

        peak = peak_rss_mb(web.pid) or 0.0
        residu = scan_residu_plaintext([web_tmp, web_uploads], fixture['sidik_jari'])

        if total_dekripsi != fixture['bytes']:
            raise RuntimeError(
                f'Ukuran hasil dekripsi {total_dekripsi} != {fixture["bytes"]} byte'
            )

        if selesai - mulai > timeout:
            raise RuntimeError(f'Melebihi timeout {timeout:.0f} s')

        return {
            'status': 'ok',
            'encrypt_s': selesai_unggah - mulai,
            'decrypt_s': selesai - selesai_unggah,
            'total_s': selesai - mulai,
            'digest': digest,
            'peak_rss_mb': peak,
            'baseline_rss_mb': baseline,
            'delta_rss_mb': max(0.0, peak - baseline),
            'size_bytes': fixture['bytes'],
            'ciphertext_bytes': sum(
                p.stat().st_size for p in web_uploads.rglob('*.enc')
            ),
            'residu': residu,
        }
    except MemoryError as exc:
        return {'status': 'oom', 'error': f'MemoryError: {exc}'}
    except Exception as exc:  # noqa: BLE001 - kegagalan satu iterasi harus dilaporkan
        jejak = web.tail(400) if not web.alive() else ''
        status = 'oom' if 'MemoryError' in jejak else 'error'
        return {
            'status': status,
            'error': f'{type(exc).__name__}: {exc}',
            'traceback': traceback.format_exc(),
        }
    finally:
        web.stop()
        shutil.rmtree(web_tmp, ignore_errors=True)
        shutil.rmtree(web_uploads, ignore_errors=True)
        db_file.unlink(missing_ok=True)


# ==========================================
# 2b. WORKER TERISOLASI (MODE SINTETIS)
def worker(task, koneksi):
    try:
        if task['rlimit_mb']:
            batas = int(task['rlimit_mb']) * MiB
            resource.setrlimit(resource.RLIMIT_AS, (batas, batas))

        baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        cipher_path = Path(task['iteration_dir']) / 'ciphertext.enc'
        kek_cipher = AESGCM(AESGCM.generate_key(bit_length=256))

        fungsi = jalankan_chunked if task['scenario'] == 'usulan' else jalankan_inmemory
        hasil = fungsi(
            task['source'], cipher_path, task['chunk_size'], task['kms_url'], kek_cipher
        )

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
        hasil.update(
            status='ok',
            peak_rss_mb=peak,
            baseline_rss_mb=baseline,
            delta_rss_mb=max(0.0, peak - baseline),
            size_bytes=task['size_bytes'],
            ciphertext_bytes=cipher_path.stat().st_size,
        )
        koneksi.send(hasil)
    except MemoryError as exc:
        koneksi.send({'status': 'oom', 'error': f'MemoryError: {exc}'})
    except BaseException as exc:  # noqa: BLE001 - kegagalan worker harus dilaporkan
        koneksi.send({
            'status': 'error',
            'error': f'{type(exc).__name__}: {exc}',
            'traceback': traceback.format_exc(),
        })
    finally:
        try:
            koneksi.close()
        except OSError:
            pass


def eksekusi_worker(context, task, timeout):
    penerima, pengirim = context.Pipe(duplex=False)
    proses = context.Process(target=worker, args=(task, pengirim))
    proses.start()
    pengirim.close()
    proses.join(timeout)

    timeout_terjadi = proses.is_alive()
    if timeout_terjadi:
        proses.terminate()
        proses.join(10)
        if proses.is_alive():
            proses.kill()
            proses.join(5)

    hasil = None
    if penerima.poll(1.0):
        try:
            hasil = penerima.recv()
        except EOFError:
            hasil = None
    penerima.close()

    if hasil is None:
        if timeout_terjadi:
            status = 'timeout'
        elif proses.exitcode == -9:
            status = 'oom_killed'
        else:
            status = 'crash'
        return {'status': status, 'exitcode': proses.exitcode}

    hasil['exitcode'] = proses.exitcode
    if timeout_terjadi:
        return {'status': 'timeout', 'exitcode': proses.exitcode}
    return hasil


# ==========================================
# 3. ORKESTRASI & AGREGASI
# ==========================================
def buat_baris_end_to_end(scenario, size_mb, iteration, hasil, sha_diharapkan, residu):
    """Baris hasil untuk mode end-to-end; peak RSS berasal dari VmHWM proses web."""
    status = hasil.get('status', 'crash')
    ok = status == 'ok'

    def bulat(nilai, digit=4):
        return round(nilai, digit) if nilai is not None else None

    size_bytes = hasil.get('size_bytes')
    ukuran_mb_aktual = (size_bytes / MiB) if size_bytes else size_mb
    latensi = hasil.get('total_s') if ok else None
    enkripsi_s = hasil.get('encrypt_s') if ok else None
    dekripsi_s = hasil.get('decrypt_s') if ok else None
    digest = hasil.get('digest')
    integritas = bool(ok and ukuran_mb_aktual > 0 and digest == sha_diharapkan)

    return {
        'skenario': scenario,
        'ukuran_mb': size_mb,
        'iterasi': iteration,
        'status': status,
        'latensi_enkripsi_s': bulat(enkripsi_s),
        'latensi_dekripsi_s': bulat(dekripsi_s),
        'latensi_total_s': bulat(latensi),
        'peak_memori_mb': bulat(hasil.get('peak_rss_mb'), 2),
        'baseline_memori_mb': bulat(hasil.get('baseline_rss_mb'), 2),
        'delta_memori_mb': bulat(hasil.get('delta_rss_mb'), 2),
        'throughput_mbps': bulat((ukuran_mb_aktual / latensi) if latensi else None, 3),
        'throughput_enkripsi_mbps': bulat(
            (ukuran_mb_aktual / enkripsi_s) if enkripsi_s else None, 3
        ),
        'throughput_dekripsi_mbps': bulat(
            (ukuran_mb_aktual / dekripsi_s) if dekripsi_s else None, 3
        ),
        'ukuran_plaintext_byte': size_bytes,
        'ukuran_ciphertext_byte': hasil.get('ciphertext_bytes'),
        'integritas': integritas,
        'residu_plaintext': len(residu),
        'residu_ditemukan': residu,
        'error': hasil.get('error', '') if not ok else '',
    }


def buat_baris(scenario, size_mb, iteration, hasil, sha_diharapkan, residu):
    status = hasil.get('status', 'crash')
    ok = status == 'ok'

    def bulat(nilai, digit=4):
        return round(nilai, digit) if nilai is not None else None

    size_bytes = hasil.get('size_bytes')
    ukuran_mb_aktual = (size_bytes / MiB) if size_bytes else size_mb
    latensi = hasil.get('total_s') if ok else None
    enkripsi_s = hasil.get('encrypt_s') if ok else None
    dekripsi_s = hasil.get('decrypt_s') if ok else None

    return {
        'skenario': scenario,
        'ukuran_mb': size_mb,
        'iterasi': iteration,
        'status': status,
        'latensi_enkripsi_s': bulat(enkripsi_s),
        'latensi_dekripsi_s': bulat(dekripsi_s),
        'latensi_total_s': bulat(latensi),
        'peak_memori_mb': bulat(hasil.get('peak_rss_mb'), 2),
        'baseline_memori_mb': bulat(hasil.get('baseline_rss_mb'), 2),
        'delta_memori_mb': bulat(hasil.get('delta_rss_mb'), 2),
        'throughput_mbps': bulat((ukuran_mb_aktual / latensi) if latensi else None, 3),
        'throughput_enkripsi_mbps': bulat(
            (ukuran_mb_aktual / enkripsi_s) if enkripsi_s else None, 3
        ),
        'throughput_dekripsi_mbps': bulat(
            (ukuran_mb_aktual / dekripsi_s) if dekripsi_s else None, 3
        ),
        'ukuran_plaintext_byte': size_bytes,
        'ukuran_ciphertext_byte': hasil.get('ciphertext_bytes'),
        'integritas': bool(ok and hasil.get('digest') == sha_diharapkan),
        'residu_plaintext': len(residu),
        'residu_ditemukan': residu,
        'error': hasil.get('error', '') if not ok else '',
    }


def jalankan_iterasi(context, task, sha_diharapkan, sidik_jari, timeout, label):
    iteration_dir = Path(task['iteration_dir'])
    shutil.rmtree(iteration_dir, ignore_errors=True)
    iteration_dir.mkdir(parents=True, exist_ok=True)

    hasil = eksekusi_worker(context, task, timeout)
    residu = scan_residu_plaintext([iteration_dir], sidik_jari)
    baris = buat_baris(
        task['scenario'], task['size_mb'], task['iteration'], hasil, sha_diharapkan, residu
    )

    if hasil.get('status') != 'ok':
        detail = hasil.get('error') or f"exitcode={hasil.get('exitcode')}"
        print(f'  [GAGAL] {label}: {baris["status"]} ({detail})', flush=True)

    shutil.rmtree(iteration_dir, ignore_errors=True)
    return baris


def agregasi(daftar_baris, scenario, size_mb, jumlah_iterasi, ambang_cv):
    valid = [row for row in daftar_baris if row['status'] == 'ok']
    gagal = [row for row in daftar_baris if row['status'] != 'ok']
    hitung_gagal = Counter(row['status'] for row in gagal)

    latensi = descriptive([row['latensi_total_s'] for row in valid])
    enkripsi = descriptive([row['latensi_enkripsi_s'] for row in valid])
    dekripsi = descriptive([row['latensi_dekripsi_s'] for row in valid])
    memori = descriptive([row['peak_memori_mb'] for row in valid])
    delta_memori = descriptive([row['delta_memori_mb'] for row in valid])
    throughput = descriptive([row['throughput_mbps'] for row in valid])
    throughput_enkripsi = descriptive([row['throughput_enkripsi_mbps'] for row in valid])
    throughput_dekripsi = descriptive([row['throughput_dekripsi_mbps'] for row in valid])

    integritas_lulus = sum(1 for row in valid if row['integritas'])
    integritas_gagal = len(valid) - integritas_lulus
    residu_iterasi = sum(1 for row in valid if row['residu_plaintext'])

    def bulat(nilai, digit):
        return round(nilai, digit) if nilai is not None else None

    cv_nilai = {
        'latensi_enkripsi_cv_pct': bulat(enkripsi['cv_pct'], 2),
        'latensi_dekripsi_cv_pct': bulat(dekripsi['cv_pct'], 2),
        'latensi_total_cv_pct': bulat(latensi['cv_pct'], 2),
        'peak_memori_cv_pct': bulat(memori['cv_pct'], 2),
        'throughput_cv_pct': bulat(throughput['cv_pct'], 2),
        'throughput_enkripsi_cv_pct': bulat(throughput_enkripsi['cv_pct'], 2),
        'throughput_dekripsi_cv_pct': bulat(throughput_dekripsi['cv_pct'], 2),
    }
    cv_melampaui = [
        {'metrik': label, 'cv_pct': cv_nilai[kunci]}
        for kunci, label in CV_METRIK
        if cv_nilai[kunci] is not None and cv_nilai[kunci] > ambang_cv
    ]
    nilai_cv = [nilai for nilai in cv_nilai.values() if nilai is not None]
    cv_maks = max(nilai_cv) if nilai_cv else None
    cv_lulus = not cv_melampaui

    flag = []
    if hitung_gagal.get('oom') or hitung_gagal.get('oom_killed'):
        flag.append('OOM')
    if hitung_gagal.get('crash'):
        flag.append('CRASH')
    if hitung_gagal.get('timeout'):
        flag.append('TIMEOUT')
    if hitung_gagal.get('error'):
        flag.append('ERROR')
    if integritas_gagal:
        flag.append('INTEGRITAS_GAGAL')
    if residu_iterasi:
        flag.append('RESIDU_PLAINTEXT')
    if cv_melampaui:
        rincian = ', '.join(
            f'{item["metrik"]}={item["cv_pct"]:.2f}%' for item in cv_melampaui
        )
        flag.append(f'CV>{ambang_cv:g}% ({rincian})')

    return {
        'skenario': scenario,
        'ukuran_mb': size_mb,
        'ukuran_label': size_label(size_mb),
        'iterasi_diminta': jumlah_iterasi,
        'n_ok': len(valid),
        'n_gagal': len(gagal),
        'status_gagal': dict(hitung_gagal),
        'latensi_enkripsi_mean_s': bulat(enkripsi['mean'], 4),
        'latensi_enkripsi_sd_s': bulat(enkripsi['sd'], 4),
        'latensi_enkripsi_cv_pct': cv_nilai['latensi_enkripsi_cv_pct'],
        'latensi_dekripsi_mean_s': bulat(dekripsi['mean'], 4),
        'latensi_dekripsi_sd_s': bulat(dekripsi['sd'], 4),
        'latensi_dekripsi_cv_pct': cv_nilai['latensi_dekripsi_cv_pct'],
        'latensi_total_mean_s': bulat(latensi['mean'], 4),
        'latensi_total_sd_s': bulat(latensi['sd'], 4),
        'latensi_total_cv_pct': cv_nilai['latensi_total_cv_pct'],
        'peak_memori_mean_mb': bulat(memori['mean'], 2),
        'peak_memori_sd_mb': bulat(memori['sd'], 2),
        'peak_memori_cv_pct': cv_nilai['peak_memori_cv_pct'],
        'delta_memori_mean_mb': bulat(delta_memori['mean'], 2),
        'delta_memori_sd_mb': bulat(delta_memori['sd'], 2),
        'throughput_mean_mbps': bulat(throughput['mean'], 3),
        'throughput_sd_mbps': bulat(throughput['sd'], 3),
        'throughput_cv_pct': cv_nilai['throughput_cv_pct'],
        'throughput_enkripsi_mean_mbps': bulat(throughput_enkripsi['mean'], 3),
        'throughput_enkripsi_sd_mbps': bulat(throughput_enkripsi['sd'], 3),
        'throughput_enkripsi_cv_pct': cv_nilai['throughput_enkripsi_cv_pct'],
        'throughput_dekripsi_mean_mbps': bulat(throughput_dekripsi['mean'], 3),
        'throughput_dekripsi_sd_mbps': bulat(throughput_dekripsi['sd'], 3),
        'throughput_dekripsi_cv_pct': cv_nilai['throughput_dekripsi_cv_pct'],
        'cv_maks_pct': cv_maks,
        'cv_melampaui': cv_melampaui,
        'cv_lulus': cv_lulus,
        'integritas_lulus': integritas_lulus,
        'integritas_gagal': integritas_gagal,
        'iterasi_dengan_residu': residu_iterasi,
        'flag': flag,
        'status': 'OK' if not flag else 'ERROR',
    }


# ==========================================
# 4. PELAPORAN
# ==========================================
RAW_FIELDS = [
    'skenario', 'ukuran_mb', 'iterasi', 'status', 'latensi_enkripsi_s',
    'latensi_dekripsi_s', 'latensi_total_s', 'peak_memori_mb', 'baseline_memori_mb',
    'delta_memori_mb', 'throughput_mbps', 'throughput_enkripsi_mbps',
    'throughput_dekripsi_mbps', 'ukuran_plaintext_byte', 'ukuran_ciphertext_byte',
    'integritas', 'residu_plaintext', 'error',
]

RINGKASAN_FIELDS = [
    'skenario', 'ukuran_label', 'ukuran_mb', 'iterasi_diminta', 'n_ok', 'n_gagal',
    'latensi_enkripsi_mean_s', 'latensi_enkripsi_sd_s', 'latensi_enkripsi_cv_pct',
    'latensi_dekripsi_mean_s', 'latensi_dekripsi_sd_s', 'latensi_dekripsi_cv_pct',
    'latensi_total_mean_s', 'latensi_total_sd_s', 'latensi_total_cv_pct',
    'peak_memori_mean_mb', 'peak_memori_sd_mb', 'peak_memori_cv_pct',
    'delta_memori_mean_mb', 'delta_memori_sd_mb',
    'throughput_mean_mbps', 'throughput_sd_mbps', 'throughput_cv_pct',
    'throughput_enkripsi_mean_mbps', 'throughput_enkripsi_sd_mbps',
    'throughput_enkripsi_cv_pct',
    'throughput_dekripsi_mean_mbps', 'throughput_dekripsi_sd_mbps',
    'throughput_dekripsi_cv_pct',
    'cv_maks_pct', 'cv_lulus', 'cv_melampaui',
    'integritas_lulus', 'integritas_gagal', 'iterasi_dengan_residu', 'flag', 'status',
]


def tulis_csv(path, fieldnames, rows):
    """Tulis CSV secara atomik (temp + rename) agar tidak pernah setengah jadi."""
    tmp = Path(f'{path}.tmp')
    with open(tmp, 'w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            siap = dict(row)
            if isinstance(siap.get('flag'), list):
                siap['flag'] = ', '.join(siap['flag'])
            if isinstance(siap.get('status_gagal'), dict):
                siap['status_gagal'] = json.dumps(siap['status_gagal'])
            if isinstance(siap.get('cv_melampaui'), list):
                siap['cv_melampaui'] = ', '.join(
                    f'{item["metrik"]}={item["cv_pct"]:.2f}%'
                    for item in siap['cv_melampaui']
                )
            writer.writerow({key: siap.get(key) for key in fieldnames})
    os.replace(tmp, path)


def fmt(nilai, digit=3):
    return '-' if nilai is None else f'{nilai:.{digit}f}'


def kesimpulan_cv(group, ambang_cv):
    """Kesimpulan reliabilitas satu grup berdasarkan CV antar-iterasi."""
    if not group['n_ok']:
        return 'TIDAK ADA ITERASI VALID'
    if group['n_ok'] < 2:
        return 'CV tidak dapat dihitung (butuh >= 2 iterasi valid)'
    if group['cv_lulus']:
        return f'LULUS (semua CV <= {ambang_cv:g}%, CV maks {fmt(group["cv_maks_pct"], 2)}%)'
    rincian = ', '.join(
        f'{item["metrik"]} {item["cv_pct"]:.2f}%' for item in group['cv_melampaui']
    )
    return f'GAGAL (CV > {ambang_cv:g}%: {rincian})'


def cetak_ringkasan(groups, ambang_cv=CV_THRESHOLD):
    header = (
        f'{"Skenario":<12} {"Ukuran":>7} {"n":>3} '
        f'{"Enc(s)":>8} {"Dec(s)":>8} {"Total(s)":>9} '
        f'{"Peak(MB)":>9} {"EncMB/s":>8} {"DecMB/s":>8} '
        f'{"Integritas":>10} {"Residu":>6} Status'
    )
    print()
    print('=' * len(header))
    print('RINGKASAN HASIL BENCHMARK')
    print('=' * len(header))
    print(header)
    print('-' * len(header))
    for group in groups:
        integritas = f"{group['integritas_lulus']}/{group['n_ok']}"
        print(
            f"{group['skenario']:<12} {group['ukuran_label']:>7} {group['n_ok']:>3} "
            f"{fmt(group['latensi_enkripsi_mean_s'], 3):>8} "
            f"{fmt(group['latensi_dekripsi_mean_s'], 3):>8} "
            f"{fmt(group['latensi_total_mean_s'], 3):>9} "
            f"{fmt(group['peak_memori_mean_mb'], 1):>9} "
            f"{fmt(group['throughput_enkripsi_mean_mbps'], 1):>8} "
            f"{fmt(group['throughput_dekripsi_mean_mbps'], 1):>8} "
            f"{integritas:>10} {group['iterasi_dengan_residu']:>6} {group['status']}"
        )
        if group['flag']:
            print(f"             -> flag: {', '.join(group['flag'])}")
    print('=' * len(header))

    cv_header = (
        f'{"Skenario":<12} {"Ukuran":>7} {"n":>3} '
        f'{"enc%":>7} {"dec%":>7} {"total%":>7} {"peak%":>7} '
        f'{"thpt%":>7} {"tEnc%":>7} {"tDec%":>7} {"maks%":>7}'
    )
    print()
    print('=' * 78)
    print(f'KOEFISIEN VARIASI ANTAR-ITERASI (ambang {ambang_cv:g}%)')
    print('=' * 78)
    print(cv_header)
    print('-' * len(cv_header))
    for group in groups:
        print(
            f"{group['skenario']:<12} {group['ukuran_label']:>7} {group['n_ok']:>3} "
            f"{fmt(group['latensi_enkripsi_cv_pct'], 2):>7} "
            f"{fmt(group['latensi_dekripsi_cv_pct'], 2):>7} "
            f"{fmt(group['latensi_total_cv_pct'], 2):>7} "
            f"{fmt(group['peak_memori_cv_pct'], 2):>7} "
            f"{fmt(group['throughput_cv_pct'], 2):>7} "
            f"{fmt(group['throughput_enkripsi_cv_pct'], 2):>7} "
            f"{fmt(group['throughput_dekripsi_cv_pct'], 2):>7} "
            f"{fmt(group['cv_maks_pct'], 2):>7}"
        )
    print('-' * len(cv_header))
    print('enc=latensi enkripsi, dec=latensi dekripsi, total=latensi total,')
    print('peak=peak memori, thpt=throughput total, tEnc/tDec=throughput enkripsi/dekripsi.')
    print()

    print('KESIMPULAN RELIABILITAS (CV antar-iterasi)')
    print('-' * 78)
    for group in groups:
        print(
            f"  {group['skenario']:<12} {group['ukuran_label']:>7}: "
            f"{kesimpulan_cv(group, ambang_cv)}"
        )
    print('=' * 78)

    lulus = [g for g in groups if g['cv_lulus'] and g['n_ok'] >= 2]
    total = [g for g in groups if g['n_ok'] >= 2]
    if total:
        print(
            f'\n[RINGKAS] {len(lulus)}/{len(total)} grup memenuhi kriteria CV <= '
            f'{ambang_cv:g}%.'
        )


# ==========================================
# 5. CLI
# ==========================================
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description='Benchmark Chunked-Streaming + Envelope Encryption vs In-Memory Buffering.'
    )
    parser.add_argument('--sizes', type=int, nargs='+', default=None, metavar='MB',
                        help='Ukuran file dummy dalam MB (default: 10 50 100 500 1024)')
    parser.add_argument('--dummy-dir', default=str(DEFAULT_DUMMY_DIR),
                        help=f'Direktori file dummy (default: {DEFAULT_DUMMY_DIR})')
    parser.add_argument('--ext', default='pdf', help='Ekstensi file dummy (default: pdf)')
    parser.add_argument('--iterations', type=int, default=30,
                        help='Jumlah iterasi terukur per skenario/ukuran (default: 30)')
    parser.add_argument('--warmup', type=int, default=1,
                        help='Iterasi pemanasan yang tidak dihitung (default: 1)')
    parser.add_argument('--chunk-kb', type=int, default=64,
                        help='Ukuran chunk streaming dalam KB (default: 64)')
    parser.add_argument('--workdir', default=None,
                        help='Direktori kerja sementara (default: <output>/kerja_<run>)')
    parser.add_argument('--output', default='hasil_pengujian/benchmark',
                        help='Direktori keluaran (default: hasil_pengujian/benchmark)')
    parser.add_argument('--kms-url', default=None,
                        help='Gunakan KMS HTTP untuk envelope encryption, mis. http://127.0.0.1:5001')
    parser.add_argument('--timeout', type=float, default=None,
                        help='Timeout per iterasi (detik); default otomatis per ukuran')
    parser.add_argument('--rlimit-mb', default='auto',
                        help="Batas virtual memory worker: 'auto' (default), angka MB, atau 0")
    parser.add_argument('--cv-threshold', type=float, default=CV_THRESHOLD,
                        help='Ambang koefisien variasi dalam persen (default: 5)')
    parser.add_argument('--end-to-end', action='store_true',
                        help='Ukur aplikasi asli (dummy_web / dummy_web_konvensional) lewat HTTP, '
                             'bukan replika sintetis. KMS dinyalakan otomatis.')
    args = parser.parse_args(argv)

    if args.iterations <= 0:
        parser.error('--iterations harus > 0')
    if args.warmup < 0:
        parser.error('--warmup tidak boleh negatif')
    if args.chunk_kb <= 0:
        parser.error('--chunk-kb harus > 0')
    if args.end_to_end and args.kms_url:
        parser.error('--end-to-end menyalakan KMS otomatis; jangan gabungkan dengan --kms-url')

    tersedia = daftar_ukuran_tersedia(args.dummy_dir, args.ext)
    if not tersedia:
        parser.error(f'Tidak ada file *.{args.ext} di {args.dummy_dir}')
    args.sizes = sorted(set(args.sizes or [s for s in UKURAN_BAWAAN if s in tersedia]))
    if not args.sizes:
        args.sizes = tersedia
    tidak_ada = [s for s in args.sizes if s not in tersedia]
    if tidak_ada:
        parser.error(
            f'Ukuran tidak tersedia: {tidak_ada}. Tersedia: {tersedia}'
        )
    return args


def tentukan_rlimit(args, max_size_mb):
    if str(args.rlimit_mb).lower() == 'auto':
        tersedia = available_ram_mb()
        if not tersedia:
            return 0
        return max(1024, int(tersedia * 0.75))
    nilai = int(args.rlimit_mb)
    if nilai == 0 and max_size_mb * 3 > (available_ram_mb() or 0):
        raise SystemExit(
            '[FATAL] RLIMIT dimatikan sementara RAM tersedia tidak cukup untuk skenario '
            f'in-memory {size_label(max_size_mb)} (butuh ~{max_size_mb * 3} MB). '
            'Gunakan --rlimit-mb auto agar OOM tercatat terkontrol.'
        )
    return nilai


def jalankan_benchmark_end_to_end(args, sizes, fixtures, output_dir, workdir, rlimit_mb):
    """Orkestrasi mode end-to-end: KMS bersama + per-iterasi server web terisolasi."""
    workspace = siapkan_workspace(workdir.parent / 'e2e')
    raw_path = output_dir / 'raw.csv'
    kms_port = free_port()
    kms = start_kms(kms_port, workspace['logs'] / 'kms.log')
    kms_url = f'http://127.0.0.1:{kms_port}'
    os.environ['KMS_TOKEN'] = kms.token
    raw_rows = []
    groups = []
    try:
        for size in sizes:
            fixture = fixtures[size]
            timeout = args.timeout or max(180.0, size * 1.5)
            print(f'\n[2/3] Ukuran {size_label(size)} (timeout {timeout:.0f} s/iterasi)',
                  flush=True)

            for warmup_index in range(1, args.warmup + 1):
                for scenario in SKENARIO:
                    hasil = _jalankan_end_to_end(
                        args, workspace, fixture, scenario, 0, kms_url, rlimit_mb, timeout,
                        kms_token=kms.token,
                    )
                    print(
                        f'  [warm-up] {scenario:<12} status={hasil.get("status")}',
                        flush=True,
                    )

            rows_for_size = []
            for iteration in range(1, args.iterations + 1):
                for scenario in SKENARIO:
                    hasil = _jalankan_end_to_end(
                        args, workspace, fixture, scenario, iteration, kms_url,
                        rlimit_mb, timeout, kms_token=kms.token,
                    )
                    residu = hasil.pop('residu', [])
                    row = buat_baris_end_to_end(
                        scenario, size, iteration, hasil, fixture['sha256'], residu
                    )
                    raw_rows.append(row)
                    rows_for_size.append(row)
                    tulis_csv(raw_path, RAW_FIELDS, raw_rows)
                    if row['status'] != 'ok':
                        detail = hasil.get('error') or 'tidak diketahui'
                        print(
                            f'  [GAGAL] {scenario} iterasi {iteration}: '
                            f'{row["status"]} ({detail})',
                            flush=True,
                        )
                    else:
                        print(
                            f'  iter {iteration:02d}/{args.iterations} {scenario:<12} '
                            f'{size_label(size):>7} latensi={row["latensi_total_s"]:.3f}s '
                            f'peak={row["peak_memori_mb"]:.1f}MB '
                            f'enc={row["throughput_enkripsi_mbps"]:.1f}MB/s '
                            f'dec={row["throughput_dekripsi_mbps"]:.1f}MB/s '
                            f'integritas={"OK" if row["integritas"] else "GAGAL"} '
                            f'residu={row["residu_plaintext"]}',
                            flush=True,
                        )

            for scenario in SKENARIO:
                kelompok = [row for row in rows_for_size if row['skenario'] == scenario]
                groups.append(
                    agregasi(kelompok, scenario, size, args.iterations, args.cv_threshold)
                )
    finally:
        kms.stop()
    return raw_rows, groups


def jalankan_benchmark_sintetis(args, sizes, fixtures, output_dir, workdir, rlimit_mb):
    context = mp.get_context('spawn')
    raw_path = output_dir / 'raw.csv'
    raw_rows = []
    groups = []
    for size in sizes:
        fixture = fixtures[size]
        timeout = args.timeout or max(180.0, size * 1.5)
        print(f'\n[2/3] Ukuran {size_label(size)} (timeout {timeout:.0f} s/iterasi)', flush=True)

        for warmup_index in range(1, args.warmup + 1):
            for scenario in SKENARIO:
                task = {
                    'scenario': scenario,
                    'iteration': 0,
                    'size_mb': size,
                    'size_bytes': fixture['bytes'],
                    'source': str(fixture['path']),
                    'iteration_dir': str(workdir / f'{size}MB_warmup_{warmup_index}_{scenario}'),
                    'chunk_size': args.chunk_kb * 1024,
                    'kms_url': args.kms_url,
                    'rlimit_mb': rlimit_mb,
                }
                row = jalankan_iterasi(
                    context, task, fixture['sha256'], fixture['sidik_jari'], timeout,
                    f'{scenario} warm-up {warmup_index}',
                )
                print(f'  [warm-up] {scenario:<12} status={row["status"]}', flush=True)

        rows_for_size = []
        for iteration in range(1, args.iterations + 1):
            for scenario in SKENARIO:
                task = {
                    'scenario': scenario,
                    'iteration': iteration,
                    'size_mb': size,
                    'size_bytes': fixture['bytes'],
                    'source': str(fixture['path']),
                    'iteration_dir': str(workdir / f'{size}MB_iter_{iteration:02d}_{scenario}'),
                    'chunk_size': args.chunk_kb * 1024,
                    'kms_url': args.kms_url,
                    'rlimit_mb': rlimit_mb,
                }
                row = jalankan_iterasi(
                    context, task, fixture['sha256'], fixture['sidik_jari'], timeout,
                    f'{scenario} iterasi {iteration}',
                )
                raw_rows.append(row)
                rows_for_size.append(row)
                tulis_csv(raw_path, RAW_FIELDS, raw_rows)
                if row['status'] == 'ok':
                    print(
                        f'  iter {iteration:02d}/{args.iterations} {scenario:<12} '
                        f'{size_label(size):>7} latensi={row["latensi_total_s"]:.3f}s '
                        f'peak={row["peak_memori_mb"]:.1f}MB '
                        f'enc={row["throughput_enkripsi_mbps"]:.1f}MB/s '
                        f'dec={row["throughput_dekripsi_mbps"]:.1f}MB/s '
                        f'integritas={"OK" if row["integritas"] else "GAGAL"} '
                        f'residu={row["residu_plaintext"]}',
                        flush=True,
                    )

        for scenario in SKENARIO:
            kelompok = [row for row in rows_for_size if row['skenario'] == scenario]
            groups.append(
                agregasi(kelompok, scenario, size, args.iterations, args.cv_threshold)
            )
    return raw_rows, groups


def main(argv=None):
    args = parse_args(argv)
    mulai = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    run_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir = Path(args.output).resolve() / run_id
    workdir = Path(args.workdir).resolve() if args.workdir else output_dir / 'kerja'
    output_dir.mkdir(parents=True, exist_ok=True)
    workdir.mkdir(parents=True, exist_ok=True)

    sizes = args.sizes
    rlimit_mb = tentukan_rlimit(args, max(sizes))
    print('=' * 78)
    print('BENCHMARK: CHUNKED-STREAMING + ENVELOPE vs IN-MEMORY BUFFERING')
    print('=' * 78)
    print(f'Ukuran          : {", ".join(size_label(s) for s in sizes)}')
    print(f'Iterasi         : {args.iterations} (+ {args.warmup} warm-up)')
    print(f'Mode            : {"END-TO-END (HTTP ke aplikasi asli)" if args.end_to_end else "SINTETIS (replika di worker)"}')
    if args.end_to_end:
        print(f'Aplikasi        : usulan={SKENARIO_MODUL["usulan"]}, '
              f'konvensional={SKENARIO_MODUL["konvensional"]}')
        print('Envelope        : KMS HTTP (dinyalakan otomatis)')
    else:
        print(f'Chunk streaming : {args.chunk_kb} KB')
        print(f'Envelope        : {"KMS HTTP " + args.kms_url if args.kms_url else "KEK lokal (simulasi KMS)"}')
    print(f'Ambang CV       : {args.cv_threshold:g}%')
    print(f'Output          : {output_dir}')
    print('=' * 78, flush=True)

    fixtures = {}
    print('\n[1/3] Memeriksa file dummy...', flush=True)
    for size in sizes:
        path = resolve_dummy(args.dummy_dir, size, args.ext)
        fixture = {
            'path': path,
            'bytes': path.stat().st_size,
            'sha256': sha256_file(path),
            'sidik_jari': cuplikan_awal(path),
        }
        fixtures[size] = fixture
        print(
            f'  - {size_label(size):>7}: {path.name} '
            f'({fixture["bytes"]} byte) sha256={fixture["sha256"][:16]}...',
            flush=True,
        )

    if args.end_to_end:
        e2e_rlimit = 0 if str(args.rlimit_mb).lower() == 'auto' else int(args.rlimit_mb)
        print(f'RLIMIT server   : {e2e_rlimit or "nonaktif"} MB')
        print('=' * 78, flush=True)
        try:
            raw_rows, groups = jalankan_benchmark_end_to_end(
                args, sizes, fixtures, output_dir, workdir, e2e_rlimit
            )
        except KeyboardInterrupt:
            print('\n[DIHENTIKAN] Benchmark dibatalkan. raw.csv parsial tetap tersimpan.',
                  flush=True)
            print(f'  Analisis parsial: python3 pengujian/analisis_data.py "{output_dir}"')
            return 130
    else:
        print(f'RLIMIT worker   : {rlimit_mb or "nonaktif"} MB')
        print('=' * 78, flush=True)
        try:
            raw_rows, groups = jalankan_benchmark_sintetis(
                args, sizes, fixtures, output_dir, workdir, rlimit_mb
            )
        except KeyboardInterrupt:
            print('\n[DIHENTIKAN] Benchmark dibatalkan. raw.csv parsial tetap tersimpan.',
                  flush=True)
            print(f'  Analisis parsial: python3 pengujian/analisis_data.py "{output_dir}"')
            return 130

    print('\n[3/3] Menulis laporan...', flush=True)
    tulis_csv(output_dir / 'raw.csv', RAW_FIELDS, raw_rows)
    tulis_csv(output_dir / 'ringkasan.csv', RINGKASAN_FIELDS, groups)

    meta = {
        'mulai': mulai,
        'platform': sys.platform,
        'python': sys.version.split()[0],
        'cpu_core': os.cpu_count(),
        'ram_tersedia_mb': round(available_ram_mb() or 0, 1),
        'mode': 'end-to-end' if args.end_to_end else 'sintetis',
        'aplikasi': SKENARIO_MODUL if args.end_to_end else None,
        'ukuran_mb': sizes,
        'iterasi': args.iterations,
        'warmup': args.warmup,
        'chunk_kb': None if args.end_to_end else args.chunk_kb,
        'rlimit_mb': rlimit_mb,
        'envelope': (
            'kms:otomatis' if args.end_to_end
            else (f'kms:{args.kms_url}' if args.kms_url else 'kek-lokal')
        ),
        'ambang_cv_pct': args.cv_threshold,
        'fixtures': {
            str(size): {'path': str(info['path']), 'sha256': info['sha256'], 'byte': info['bytes']}
            for size, info in fixtures.items()
        },
        'ringkasan': groups,
    }
    (output_dir / 'meta.json').write_text(
        json.dumps(meta, indent=2, ensure_ascii=False), encoding='utf-8'
    )

    cetak_ringkasan(groups, args.cv_threshold)
    print(f'\nHasil tersimpan di: {output_dir}')
    print('  - raw.csv       (data per iterasi)')
    print('  - ringkasan.csv (statistik deskriptif + CV antar-iterasi + flag)')
    print('  - meta.json     (metadata eksperimen)')
    print('\nLangkah berikutnya:')
    print(f'  python3 pengujian/analisis_data.py "{output_dir}"')

    error = [g for g in groups if g['status'] == 'ERROR']
    if error:
        print('\n[HASIL] Ada grup dengan flag error (lihat kolom flag).')
        return 1
    print('\n[HASIL] Semua grup lolos kriteria reliabilitas.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
