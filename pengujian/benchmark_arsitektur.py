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

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DEFAULT_DUMMY_DIR,
    MiB,
    available_ram_mb,
    daftar_ukuran_tersedia,
    descriptive,
    resolve_dummy,
    sha256_file,
    size_label,
)

UKURAN_BAWAAN = [10, 50, 100, 500, 1024]
CV_THRESHOLD = 5.0
SKENARIO = ['usulan', 'konvensional']


# ==========================================
# 1. PIPELINE ENKRIPSI (DIJALANKAN DI WORKER)
# ==========================================
def _wrap_dek(dek, kms_url, kek_cipher):
    if kms_url:
        import base64

        import requests

        response = requests.post(
            f'{kms_url.rstrip("/")}/kms/encrypt-dek',
            json={'dek': base64.b64encode(dek).decode('ascii')},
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
# 2. WORKER TERISOLASI
# ==========================================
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
def buat_baris(scenario, size_mb, iteration, hasil, sha_diharapkan):
    status = hasil.get('status', 'crash')
    ok = status == 'ok'

    def bulat(nilai, digit=4):
        return round(nilai, digit) if nilai is not None else None

    latensi = hasil.get('total_s') if ok else None
    throughput = (size_mb / latensi) if latensi else None

    return {
        'skenario': scenario,
        'ukuran_mb': size_mb,
        'iterasi': iteration,
        'status': status,
        'latensi_enkripsi_s': bulat(hasil.get('encrypt_s')),
        'latensi_dekripsi_s': bulat(hasil.get('decrypt_s')),
        'latensi_total_s': bulat(latensi),
        'peak_memori_mb': bulat(hasil.get('peak_rss_mb'), 2),
        'baseline_memori_mb': bulat(hasil.get('baseline_rss_mb'), 2),
        'delta_memori_mb': bulat(hasil.get('delta_rss_mb'), 2),
        'throughput_mbps': bulat(throughput, 3),
        'ukuran_ciphertext_byte': hasil.get('ciphertext_bytes'),
        'integritas': bool(ok and hasil.get('digest') == sha_diharapkan),
        'error': hasil.get('error', '') if not ok else '',
    }


def jalankan_iterasi(context, task, sha_diharapkan, timeout, label):
    iteration_dir = Path(task['iteration_dir'])
    shutil.rmtree(iteration_dir, ignore_errors=True)
    iteration_dir.mkdir(parents=True, exist_ok=True)

    hasil = eksekusi_worker(context, task, timeout)
    baris = buat_baris(task['scenario'], task['size_mb'], task['iteration'], hasil, sha_diharapkan)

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
    memori = descriptive([row['peak_memori_mb'] for row in valid])
    throughput = descriptive([row['throughput_mbps'] for row in valid])

    integritas_lulus = sum(1 for row in valid if row['integritas'])
    integritas_gagal = len(valid) - integritas_lulus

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
    if any(
        nilai is not None and nilai > ambang_cv
        for nilai in (latensi['cv_pct'], memori['cv_pct'])
    ):
        flag.append(f'CV>{ambang_cv:g}%')

    def bulat(nilai, digit):
        return round(nilai, digit) if nilai is not None else None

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
        'latensi_total_mean_s': bulat(latensi['mean'], 4),
        'latensi_total_sd_s': bulat(latensi['sd'], 4),
        'latensi_total_cv_pct': bulat(latensi['cv_pct'], 2),
        'peak_memori_mean_mb': bulat(memori['mean'], 2),
        'peak_memori_sd_mb': bulat(memori['sd'], 2),
        'peak_memori_cv_pct': bulat(memori['cv_pct'], 2),
        'throughput_mean_mbps': bulat(throughput['mean'], 3),
        'throughput_sd_mbps': bulat(throughput['sd'], 3),
        'throughput_cv_pct': bulat(throughput['cv_pct'], 2),
        'integritas_lulus': integritas_lulus,
        'integritas_gagal': integritas_gagal,
        'flag': flag,
        'status': 'OK' if not flag else 'ERROR',
    }


# ==========================================
# 4. PELAPORAN
# ==========================================
RAW_FIELDS = [
    'skenario', 'ukuran_mb', 'iterasi', 'status', 'latensi_enkripsi_s',
    'latensi_dekripsi_s', 'latensi_total_s', 'peak_memori_mb', 'baseline_memori_mb',
    'delta_memori_mb', 'throughput_mbps', 'ukuran_ciphertext_byte', 'integritas', 'error',
]

RINGKASAN_FIELDS = [
    'skenario', 'ukuran_label', 'ukuran_mb', 'iterasi_diminta', 'n_ok', 'n_gagal',
    'latensi_enkripsi_mean_s', 'latensi_enkripsi_sd_s', 'latensi_total_mean_s',
    'latensi_total_sd_s', 'latensi_total_cv_pct', 'peak_memori_mean_mb',
    'peak_memori_sd_mb', 'peak_memori_cv_pct', 'throughput_mean_mbps',
    'throughput_sd_mbps', 'throughput_cv_pct', 'integritas_lulus', 'integritas_gagal',
    'flag', 'status',
]


def tulis_csv(path, fieldnames, rows):
    with open(path, 'w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            siap = dict(row)
            if isinstance(siap.get('flag'), list):
                siap['flag'] = ', '.join(siap['flag'])
            if isinstance(siap.get('status_gagal'), dict):
                siap['status_gagal'] = json.dumps(siap['status_gagal'])
            writer.writerow({key: siap.get(key) for key in fieldnames})


def fmt(nilai, digit=3):
    return '-' if nilai is None else f'{nilai:.{digit}f}'


def cetak_ringkasan(groups):
    header = (
        f'{"Skenario":<12} {"Ukuran":>7} {"n":>3} {"Latensi(s)":>11} {"SD":>7} {"CV%":>6} '
        f'{"Peak(MB)":>9} {"SD":>7} {"CV%":>6} {"MB/s":>8} {"Integritas":>10} Status'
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
            f"{fmt(group['latensi_total_mean_s'], 3):>11} {fmt(group['latensi_total_sd_s'], 3):>7} "
            f"{fmt(group['latensi_total_cv_pct'], 2):>6} "
            f"{fmt(group['peak_memori_mean_mb'], 1):>9} {fmt(group['peak_memori_sd_mb'], 2):>7} "
            f"{fmt(group['peak_memori_cv_pct'], 2):>6} "
            f"{fmt(group['throughput_mean_mbps'], 1):>8} {integritas:>10} {group['status']}"
        )
        if group['flag']:
            print(f"             -> flag: {', '.join(group['flag'])}")
    print('=' * len(header))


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
    args = parser.parse_args(argv)

    if args.iterations <= 0:
        parser.error('--iterations harus > 0')
    if args.warmup < 0:
        parser.error('--warmup tidak boleh negatif')
    if args.chunk_kb <= 0:
        parser.error('--chunk-kb harus > 0')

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


def main(argv=None):
    args = parse_args(argv)
    mulai = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    run_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir = Path(args.output).resolve() / run_id
    workdir = Path(args.workdir).resolve() if args.workdir else output_dir / 'kerja'
    output_dir.mkdir(parents=True, exist_ok=True)
    workdir.mkdir(parents=True, exist_ok=True)

    chunk_size = args.chunk_kb * 1024
    sizes = args.sizes
    rlimit_mb = tentukan_rlimit(args, max(sizes))

    print('=' * 78)
    print('BENCHMARK: CHUNKED-STREAMING + ENVELOPE vs IN-MEMORY BUFFERING')
    print('=' * 78)
    print(f'Ukuran          : {", ".join(size_label(s) for s in sizes)}')
    print(f'Iterasi         : {args.iterations} (+ {args.warmup} warm-up)')
    print(f'Chunk streaming : {args.chunk_kb} KB')
    print(f'Envelope        : {"KMS HTTP " + args.kms_url if args.kms_url else "KEK lokal (simulasi KMS)"}')
    print(f'RLIMIT worker   : {rlimit_mb or "nonaktif"} MB')
    print(f'Ambang CV       : {args.cv_threshold:g}%')
    print(f'Output          : {output_dir}')
    print('=' * 78, flush=True)

    fixtures = {}
    print('\n[1/3] Memeriksa file dummy...', flush=True)
    for size in sizes:
        path = resolve_dummy(args.dummy_dir, size, args.ext)
        fixture = {'path': path, 'bytes': path.stat().st_size, 'sha256': sha256_file(path)}
        fixtures[size] = fixture
        print(
            f'  - {size_label(size):>7}: {path.name} '
            f'({fixture["bytes"]} byte) sha256={fixture["sha256"][:16]}...',
            flush=True,
        )

    context = mp.get_context('spawn')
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
                    'chunk_size': chunk_size,
                    'kms_url': args.kms_url,
                    'rlimit_mb': rlimit_mb,
                }
                row = jalankan_iterasi(
                    context, task, fixture['sha256'], timeout,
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
                    'chunk_size': chunk_size,
                    'kms_url': args.kms_url,
                    'rlimit_mb': rlimit_mb,
                }
                row = jalankan_iterasi(
                    context, task, fixture['sha256'], timeout,
                    f'{scenario} iterasi {iteration}',
                )
                raw_rows.append(row)
                rows_for_size.append(row)
                if row['status'] == 'ok':
                    print(
                        f'  iter {iteration:02d}/{args.iterations} {scenario:<12} '
                        f'{size_label(size):>7} latensi={row["latensi_total_s"]:.3f}s '
                        f'peak={row["peak_memori_mb"]:.1f}MB '
                        f'throughput={row["throughput_mbps"]:.1f}MB/s '
                        f'integritas={"OK" if row["integritas"] else "GAGAL"}',
                        flush=True,
                    )

        for scenario in SKENARIO:
            kelompok = [row for row in rows_for_size if row['skenario'] == scenario]
            groups.append(
                agregasi(kelompok, scenario, size, args.iterations, args.cv_threshold)
            )

    print('\n[3/3] Menulis laporan...', flush=True)
    tulis_csv(output_dir / 'raw.csv', RAW_FIELDS, raw_rows)
    tulis_csv(output_dir / 'ringkasan.csv', RINGKASAN_FIELDS, groups)

    meta = {
        'mulai': mulai,
        'platform': sys.platform,
        'python': sys.version.split()[0],
        'cpu_core': os.cpu_count(),
        'ram_tersedia_mb': round(available_ram_mb() or 0, 1),
        'ukuran_mb': sizes,
        'iterasi': args.iterations,
        'warmup': args.warmup,
        'chunk_kb': args.chunk_kb,
        'rlimit_mb': rlimit_mb,
        'envelope': f'kms:{args.kms_url}' if args.kms_url else 'kek-lokal',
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

    cetak_ringkasan(groups)
    print(f'\nHasil tersimpan di: {output_dir}')
    print('  - raw.csv       (data per iterasi)')
    print('  - ringkasan.csv (statistik deskriptif + CV)')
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
