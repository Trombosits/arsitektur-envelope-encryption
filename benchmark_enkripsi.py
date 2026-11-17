#!/usr/bin/env python3
"""
Benchmark performa & keamanan arsitektur enkripsi.

Skenario yang dibandingkan:
  1. chunked  : Chunked-Streaming + Envelope Encryption (default 64 KB per chunk)
  2. inmemory : In-Memory Buffering + Envelope Encryption

Kedua skenario memakai envelope encryption yang sama (DEK acak per berkas,
dibungkus KEK). Perbedaannya hanya cara memproses berkas: bertahap per chunk
vs membaca seluruh berkas ke RAM.

Metrik per iterasi:
  - Peak Memory Footprint (RSS, MB)
  - Latensi pipeline enkripsi + dekripsi (detik)
  - Throughput (MB/detik)
  - Integritas SHA-256 (file awal vs hasil dekripsi)
  - Zero-footprint: scan direktori kerja + direktori tambahan untuk residu plaintext

Reliabilitas:
  - 30 iterasi per skenario/ukuran (dapat diubah)
  - Rata-rata, Standar Deviasi (sample), dan Koefisien Variasi (CV)
  - Flag ERROR jika CV > 5%, crash, atau Out-Of-Memory

Contoh pemakaian:
  python3 benchmark_enkripsi.py
  python3 benchmark_enkripsi.py --sizes 10 50 --iterations 5 --warmup 0
  python3 benchmark_enkripsi.py --kms-url http://127.0.0.1:5001
  python3 benchmark_enkripsi.py --scan-dir uploads --scan-dir /tmp/arsip

Catatan: setiap iterasi dijalankan di proses terpisah (spawn) agar peak RSS
terisolasi dan kegagalan OOM tidak menjatuhkan proses induk.
"""

import argparse
import base64
import csv
import hashlib
import json
import multiprocessing as mp
import os
import random
import shutil
import statistics
import sys
import time
import traceback
from collections import Counter
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
MiB = 1024 * 1024
DEFAULT_SIZES = [10, 50, 100, 500, 1024]  # MB (MiB)
DEFAULT_CHUNK_KB = 64
BLOCK_SIZE = 64 * 1024
MARKER_PREFIX = b'BENCH-PLAINTEXT-MARKER:'
ALLOWED_CIPHERTEXT_SUFFIXES = ('.enc',)
IGNORED_SCAN_NAMES = {'.gitkeep', '.DS_Store'}
CV_THRESHOLD_PCT = 5.0

# KEK lokal untuk mode tanpa KMS. Nilainya hanya hidup di proses worker,
# meniru peran KEK yang disimpan KMS di memori.
LOCAL_KEK_CIPHER = AESGCM(AESGCM.generate_key(bit_length=256))


# ==========================================
# 1. UTILITAS UMUM
# ==========================================
def peak_rss_mb():
    """Peak resident set size proses saat ini dalam MB."""
    try:
        import resource
    except ImportError:
        return 0.0
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == 'darwin':
        return usage / MiB
    return usage / 1024.0


def total_ram_mb():
    try:
        pages = os.sysconf('SC_PHYS_PAGES')
        page_size = os.sysconf('SC_PAGE_SIZE')
        return pages * page_size / MiB
    except (AttributeError, ValueError, OSError):
        return None


def sha256_file(path, block=MiB):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(block), b''):
            digest.update(chunk)
    return digest.hexdigest()


def size_label(size_mb):
    if size_mb >= 1024 and size_mb % 1024 == 0:
        return f'{size_mb // 1024} GB'
    return f'{size_mb} MB'


def marker_for(size_bytes):
    return MARKER_PREFIX + str(size_bytes).encode('ascii') + b'|'


# ==========================================
# 2. GENERATOR FILE DUMMY
# ==========================================
def generate_fixture(path, size_bytes, seed):
    """Buat file dummy deterministik; marker diulang tiap 64 KB agar residu
    plaintext mudah dideteksi pada sampel awal file mana pun."""
    marker = marker_for(size_bytes)
    ascii_filler = random.Random(seed + size_bytes).randbytes(BLOCK_SIZE - len(marker))
    block = marker + ascii_filler

    if path.exists() and path.stat().st_size == size_bytes:
        with open(path, 'rb') as handle:
            head = handle.read(len(marker))
        if head == marker:
            return False

    path.parent.mkdir(parents=True, exist_ok=True)
    remaining = size_bytes
    with open(path, 'wb') as handle:
        while remaining > 0:
            write_size = min(len(block), remaining)
            handle.write(block[:write_size] if write_size < len(block) else block)
            remaining -= write_size
    return True


# ==========================================
# 3. ENVELOPE ENCRYPTION (KMS ATAU KEK LOKAL)
# ==========================================
def wrap_dek(dek, kms_url):
    if kms_url:
        import requests

        response = requests.post(
            f'{kms_url.rstrip("/")}/kms/encrypt-dek',
            json={'dek': base64.b64encode(dek).decode('ascii')},
            timeout=10,
        )
        response.raise_for_status()
        payload = response.json()
        return payload['encrypted_dek'], payload['nonce_kek']

    nonce = os.urandom(12)
    wrapped = LOCAL_KEK_CIPHER.encrypt(nonce, dek, None)
    return base64.b64encode(wrapped).decode('ascii'), base64.b64encode(nonce).decode('ascii')


def unwrap_dek(encrypted_dek, nonce_kek, kms_url):
    if kms_url:
        import requests

        response = requests.post(
            f'{kms_url.rstrip("/")}/kms/decrypt-dek',
            json={'encrypted_dek': encrypted_dek, 'nonce_kek': nonce_kek},
            timeout=10,
        )
        response.raise_for_status()
        return base64.b64decode(response.json()['dek'])

    return LOCAL_KEK_CIPHER.decrypt(
        base64.b64decode(nonce_kek), base64.b64decode(encrypted_dek), None
    )


# ==========================================
# 4. PIPELINE ENKRIPSI / DEKRIPSI
# ==========================================
def run_chunked(source, ciphertext_path, plaintext_path, size_bytes, chunk_size, kms_url):
    dek = AESGCM.generate_key(bit_length=256)
    started = time.perf_counter()

    encrypted_dek, nonce_kek = wrap_dek(dek, kms_url)
    cipher = AESGCM(dek)
    with open(source, 'rb') as source_handle, open(ciphertext_path, 'wb') as out_handle:
        while True:
            chunk = source_handle.read(chunk_size)
            if not chunk:
                break
            nonce = os.urandom(12)
            out_handle.write(nonce + cipher.encrypt(nonce, chunk, None))
    encrypted_done = time.perf_counter()

    dek = unwrap_dek(encrypted_dek, nonce_kek, kms_url)
    cipher = AESGCM(dek)
    digest = hashlib.sha256()
    with open(ciphertext_path, 'rb') as in_handle, open(plaintext_path, 'wb') as out_handle:
        while True:
            blob = in_handle.read(chunk_size + 28)
            if not blob:
                break
            plaintext = cipher.decrypt(blob[:12], blob[12:], None)
            out_handle.write(plaintext)
            digest.update(plaintext)
    decrypted_done = time.perf_counter()

    return {
        'encrypt_s': encrypted_done - started,
        'decrypt_s': decrypted_done - encrypted_done,
        'total_s': decrypted_done - started,
        'digest': digest.hexdigest(),
        'ciphertext_bytes': os.path.getsize(ciphertext_path),
    }


def run_inmemory(source, ciphertext_path, plaintext_path, size_bytes, chunk_size, kms_url):
    dek = AESGCM.generate_key(bit_length=256)
    started = time.perf_counter()

    encrypted_dek, nonce_kek = wrap_dek(dek, kms_url)
    cipher = AESGCM(dek)
    with open(source, 'rb') as handle:
        plaintext = handle.read()
    nonce = os.urandom(12)
    ciphertext = cipher.encrypt(nonce, plaintext, None)
    with open(ciphertext_path, 'wb') as out_handle:
        out_handle.write(nonce)
        out_handle.write(ciphertext)
    del plaintext
    del ciphertext
    encrypted_done = time.perf_counter()

    dek = unwrap_dek(encrypted_dek, nonce_kek, kms_url)
    cipher = AESGCM(dek)
    with open(ciphertext_path, 'rb') as in_handle:
        blob = in_handle.read()
    file_nonce = blob[:12]
    encrypted_payload = blob[12:]
    del blob
    decrypted = cipher.decrypt(file_nonce, encrypted_payload, None)
    with open(plaintext_path, 'wb') as out_handle:
        out_handle.write(decrypted)
    digest = hashlib.sha256(decrypted).hexdigest()
    decrypted_done = time.perf_counter()

    return {
        'encrypt_s': encrypted_done - started,
        'decrypt_s': decrypted_done - encrypted_done,
        'total_s': decrypted_done - started,
        'digest': digest,
        'ciphertext_bytes': os.path.getsize(ciphertext_path),
    }


# ==========================================
# 5. SCAN ZERO-FOOTPRINT
# ==========================================
def scan_plaintext_residue(directories, sample_bytes=128 * 1024):
    """Cari residu plaintext: file non-ciphertext atau file yang mengandung marker.

    Mengembalikan daftar path relatif terhadap direktori yang dipindai.
    """
    findings = []
    for directory in directories:
        root = Path(directory)
        if not root.exists():
            continue
        for path in root.rglob('*'):
            if not path.is_file() or path.name in IGNORED_SCAN_NAMES:
                continue
            suspicious = not path.name.lower().endswith(ALLOWED_CIPHERTEXT_SUFFIXES)
            contains_marker = False
            try:
                with open(path, 'rb') as handle:
                    sample = handle.read(sample_bytes)
                contains_marker = MARKER_PREFIX in sample
            except OSError:
                pass
            if suspicious or contains_marker:
                try:
                    findings.append(str(path.relative_to(root)))
                except ValueError:
                    findings.append(str(path))
    return findings


# ==========================================
# 6. WORKER TERISOLASI
# ==========================================
def worker(task, connection):
    try:
        rlimit_mb = task.get('rlimit_mb')
        if rlimit_mb:
            import resource

            limit = int(rlimit_mb) * MiB
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

        baseline = peak_rss_mb()
        iteration_dir = Path(task['iteration_dir'])
        ciphertext_path = iteration_dir / 'ciphertext.enc'
        plaintext_path = iteration_dir / 'plaintext.out'

        if task['scenario'] == 'chunked':
            result = run_chunked(
                task['source'],
                ciphertext_path,
                plaintext_path,
                task['size_bytes'],
                task['chunk_size'],
                task['kms_url'],
            )
        else:
            result = run_inmemory(
                task['source'],
                ciphertext_path,
                plaintext_path,
                task['size_bytes'],
                task['chunk_size'],
                task['kms_url'],
            )

        peak = peak_rss_mb()
        result.update(
            status='ok',
            peak_rss_mb=peak,
            baseline_rss_mb=baseline,
            delta_rss_mb=max(0.0, peak - baseline),
            size_bytes=task['size_bytes'],
        )

        try:
            os.remove(plaintext_path)
        except OSError:
            pass

        connection.send(result)
    except MemoryError as exc:
        connection.send({
            'status': 'oom',
            'error': f'MemoryError: {exc}',
            'traceback': traceback.format_exc(),
        })
    except BaseException as exc:  # noqa: BLE001 - kegagalan worker harus dilaporkan
        connection.send({
            'status': 'error',
            'error': f'{type(exc).__name__}: {exc}',
            'traceback': traceback.format_exc(),
        })
    finally:
        try:
            connection.close()
        except OSError:
            pass


def execute_worker(context, task, timeout):
    receive_conn, send_conn = context.Pipe(duplex=False)
    process = context.Process(target=worker, args=(task, send_conn))
    process.start()
    send_conn.close()

    process.join(timeout)
    timed_out = process.is_alive()
    if timed_out:
        process.terminate()
        process.join(10)
        if process.is_alive():
            process.kill()
            process.join(5)

    result = None
    if receive_conn.poll(1.0):
        try:
            result = receive_conn.recv()
        except EOFError:
            result = None
    receive_conn.close()

    if result is None:
        exitcode = process.exitcode
        if timed_out:
            status = 'timeout'
        elif exitcode == -9:
            status = 'oom_killed'
        else:
            status = 'crash'
        return {'status': status, 'exitcode': exitcode}

    result['exitcode'] = process.exitcode
    if timed_out:
        return {'status': 'timeout', 'exitcode': process.exitcode}
    return result


# ==========================================
# 7. ORKESTRASI ITERASI
# ==========================================
def build_row(scenario, size_mb, iteration, result, expected_sha, residue):
    status = result.get('status', 'crash')
    ok = status == 'ok'
    total_s = result.get('total_s') if ok else None
    size_mb_float = size_mb

    throughput = size_mb_float / total_s if total_s else None
    encrypt_mbps = size_mb_float / result['encrypt_s'] if ok and result.get('encrypt_s') else None
    decrypt_mbps = size_mb_float / result['decrypt_s'] if ok and result.get('decrypt_s') else None
    integrity_ok = bool(ok and result.get('digest') == expected_sha)

    def rounded(value, digits=3):
        return round(value, digits) if value is not None else None

    return {
        'scenario': scenario,
        'size_mb': size_mb,
        'iteration': iteration,
        'status': status,
        'latency_s': rounded(total_s, 4),
        'encrypt_s': rounded(result.get('encrypt_s'), 4),
        'decrypt_s': rounded(result.get('decrypt_s'), 4),
        'peak_rss_mb': rounded(result.get('peak_rss_mb'), 2),
        'baseline_rss_mb': rounded(result.get('baseline_rss_mb'), 2),
        'delta_rss_mb': rounded(result.get('delta_rss_mb'), 2),
        'throughput_mbps': rounded(throughput),
        'encrypt_mbps': rounded(encrypt_mbps),
        'decrypt_mbps': rounded(decrypt_mbps),
        'ciphertext_bytes': result.get('ciphertext_bytes') if ok else None,
        'integrity_ok': integrity_ok,
        'zero_footprint': len(residue) == 0,
        'residue_files': '; '.join(residue),
        'error': result.get('error', '') if not ok else '',
    }


def run_iteration(context, task, expected_sha, scan_dirs, timeout, label):
    iteration_dir = Path(task['iteration_dir'])
    if iteration_dir.exists():
        shutil.rmtree(iteration_dir, ignore_errors=True)
    iteration_dir.mkdir(parents=True, exist_ok=True)

    result = execute_worker(context, task, timeout)
    residue = scan_plaintext_residue([iteration_dir, *scan_dirs])
    row = build_row(
        task['scenario'], task['size_mb'], task['iteration'], result, expected_sha, residue
    )

    if result.get('status') != 'ok':
        detail = result.get('error') or f"exitcode={result.get('exitcode')}"
        print(f'  [GAGAL] {label}: {row["status"]} ({detail})', flush=True)

    shutil.rmtree(iteration_dir, ignore_errors=True)
    return row


def aggregate(rows, scenario, size_mb, requested_iterations, cv_threshold):
    valid = [row for row in rows if row['status'] == 'ok']
    failures = [row for row in rows if row['status'] != 'ok']
    failure_counts = Counter(row['status'] for row in failures)

    def stats(values):
        clean = [value for value in values if value is not None]
        if not clean:
            return None, None, None
        mean = statistics.fmean(clean)
        if len(clean) < 2:
            return mean, None, None
        sd = statistics.stdev(clean)
        cv = (sd / mean * 100.0) if mean else None
        return mean, sd, cv

    latency_mean, latency_sd, latency_cv = stats([row['latency_s'] for row in valid])
    peak_mean, peak_sd, peak_cv = stats([row['peak_rss_mb'] for row in valid])
    throughput_mean, throughput_sd, throughput_cv = stats(
        [row['throughput_mbps'] for row in valid]
    )
    encrypt_mean, _, _ = stats([row['encrypt_s'] for row in valid])
    decrypt_mean, _, _ = stats([row['decrypt_s'] for row in valid])

    integrity_pass = sum(1 for row in valid if row['integrity_ok'])
    integrity_fail = len(valid) - integrity_pass
    residue_runs = sum(1 for row in rows if not row['zero_footprint'])

    flags = []
    if failure_counts.get('oom') or failure_counts.get('oom_killed'):
        flags.append('OOM')
    if failure_counts.get('crash'):
        flags.append('CRASH')
    if failure_counts.get('timeout'):
        flags.append('TIMEOUT')
    if failure_counts.get('error'):
        flags.append('ERROR')
    if integrity_fail:
        flags.append('INTEGRITY_FAIL')
    if residue_runs:
        flags.append('RESIDUE')
    if any(cv is not None and cv > cv_threshold for cv in (latency_cv, peak_cv)):
        flags.append(f'CV>{cv_threshold:g}%')

    def rounded(value, digits):
        return round(value, digits) if value is not None else None

    return {
        'scenario': scenario,
        'size_mb': size_mb,
        'size_label': size_label(size_mb),
        'iterations_requested': requested_iterations,
        'n_ok': len(valid),
        'n_failed': len(failures),
        'failure_counts': dict(failure_counts),
        'latency_mean_s': rounded(latency_mean, 4),
        'latency_sd_s': rounded(latency_sd, 4),
        'latency_cv_pct': rounded(latency_cv, 2),
        'encrypt_mean_s': rounded(encrypt_mean, 4),
        'decrypt_mean_s': rounded(decrypt_mean, 4),
        'peak_rss_mean_mb': rounded(peak_mean, 2),
        'peak_rss_sd_mb': rounded(peak_sd, 2),
        'peak_rss_cv_pct': rounded(peak_cv, 2),
        'throughput_mean_mbps': rounded(throughput_mean, 3),
        'throughput_sd_mbps': rounded(throughput_sd, 3),
        'throughput_cv_pct': rounded(throughput_cv, 2),
        'integrity_pass': integrity_pass,
        'integrity_fail': integrity_fail,
        'residue_runs': residue_runs,
        'cv_threshold_pct': cv_threshold,
        'flags': flags,
        'status': 'OK' if not flags else 'ERROR',
    }


# ==========================================
# 8. PELAPORAN
# ==========================================
RAW_FIELDS = [
    'scenario', 'size_mb', 'iteration', 'status', 'latency_s', 'encrypt_s', 'decrypt_s',
    'peak_rss_mb', 'baseline_rss_mb', 'delta_rss_mb', 'throughput_mbps', 'encrypt_mbps',
    'decrypt_mbps', 'ciphertext_bytes', 'integrity_ok', 'zero_footprint', 'residue_files',
    'error',
]

SUMMARY_FIELDS = [
    'scenario', 'size_label', 'size_mb', 'iterations_requested', 'n_ok', 'n_failed',
    'latency_mean_s', 'latency_sd_s', 'latency_cv_pct', 'encrypt_mean_s', 'decrypt_mean_s',
    'peak_rss_mean_mb', 'peak_rss_sd_mb', 'peak_rss_cv_pct', 'throughput_mean_mbps',
    'throughput_sd_mbps', 'throughput_cv_pct', 'integrity_pass', 'integrity_fail',
    'residue_runs', 'flags', 'status',
]


def write_csv(path, fieldnames, rows):
    with open(path, 'w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            prepared = dict(row)
            if isinstance(prepared.get('flags'), list):
                prepared['flags'] = ', '.join(prepared['flags'])
            writer.writerow({key: prepared.get(key) for key in fieldnames})


def fmt(value, digits=3):
    if value is None:
        return '-'
    return f'{value:.{digits}f}'


def print_summary_table(groups):
    header = (
        f'{"Skenario":<9} {"Ukuran":>7} {"n":>3} {"Latensi(s)":>11} {"SD":>7} {"CV%":>6} '
        f'{"Peak(MB)":>9} {"SD":>7} {"CV%":>6} {"MB/s":>8} {"Integritas":>11} {"Residu":>7} Status'
    )
    print()
    print('=' * len(header))
    print('RINGKASAN HASIL')
    print('=' * len(header))
    print(header)
    print('-' * len(header))
    for group in groups:
        integrity = f"{group['integrity_pass']}/{group['n_ok']}"
        print(
            f"{group['scenario']:<9} {group['size_label']:>7} {group['n_ok']:>3} "
            f"{fmt(group['latency_mean_s'], 3):>11} {fmt(group['latency_sd_s'], 3):>7} "
            f"{fmt(group['latency_cv_pct'], 2):>6} {fmt(group['peak_rss_mean_mb'], 1):>9} "
            f"{fmt(group['peak_rss_sd_mb'], 2):>7} {fmt(group['peak_rss_cv_pct'], 2):>6} "
            f"{fmt(group['throughput_mean_mbps'], 1):>8} {integrity:>11} "
            f"{group['residue_runs']:>7} {group['status']}"
        )
        if group['flags']:
            print(f"          -> flag: {', '.join(group['flags'])}")
    print('=' * len(header))


def build_markdown(groups, metadata):
    lines = [
        '# Laporan Benchmark Enkripsi',
        '',
        f"- Waktu: {metadata['started_at']}",
        f"- Platform: {metadata['platform']}",
        f"- Python: {metadata['python']}",
        f"- CPU: {metadata['cpu_count']} core",
        f"- Mode envelope: {metadata['envelope_mode']}",
        f"- Iterasi: {metadata['iterations']} (warm-up: {metadata['warmup']})",
        f"- Chunk size: {metadata['chunk_kb']} KB",
        f"- Ambang CV: {metadata['cv_threshold_pct']}%",
        '',
        '| Skenario | Ukuran | n | Latensi (s) | SD | CV% | Peak RSS (MB) | SD | CV% '
        '| Throughput (MB/s) | Integritas | Residu | Status |',
        '|---|---|---|---|---|---|---|---|---|---|---|---|---|',
    ]
    for group in groups:
        lines.append(
            f"| {group['scenario']} | {group['size_label']} | {group['n_ok']} "
            f"| {fmt(group['latency_mean_s'], 3)} | {fmt(group['latency_sd_s'], 3)} "
            f"| {fmt(group['latency_cv_pct'], 2)} | {fmt(group['peak_rss_mean_mb'], 1)} "
            f"| {fmt(group['peak_rss_sd_mb'], 2)} | {fmt(group['peak_rss_cv_pct'], 2)} "
            f"| {fmt(group['throughput_mean_mbps'], 1)} "
            f"| {group['integrity_pass']}/{group['n_ok']} | {group['residue_runs']} "
            f"| {group['status']} |"
        )
    lines.append('')
    flagged = [group for group in groups if group['flags']]
    if flagged:
        lines.append('## Flag Error')
        lines.append('')
        for group in flagged:
            lines.append(
                f"- {group['scenario']} / {group['size_label']}: "
                f"{', '.join(group['flags'])}"
            )
    else:
        lines.append('Tidak ada flag error.')
    lines.append('')
    return '\n'.join(lines)


# ==========================================
# 9. CLI & ORKESTRASI UTAMA
# ==========================================
def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description='Benchmark Chunked-Streaming + Envelope Encryption vs In-Memory Buffering.'
    )
    parser.add_argument('--sizes', type=int, nargs='+', default=DEFAULT_SIZES,
                        metavar='MB', help='Ukuran file dummy dalam MB (default: 10 50 100 500 1024)')
    parser.add_argument('--iterations', type=int, default=30,
                        help='Jumlah iterasi terukur per skenario/ukuran (default: 30)')
    parser.add_argument('--warmup', type=int, default=1,
                        help='Iterasi pemanasan yang tidak dihitung (default: 1)')
    parser.add_argument('--chunk-kb', type=int, default=DEFAULT_CHUNK_KB,
                        help='Ukuran chunk streaming dalam KB (default: 64)')
    parser.add_argument('--workdir', default='benchmark_work',
                        help='Direktori kerja untuk fixture dan artefak (default: benchmark_work)')
    parser.add_argument('--output', default='benchmark_results',
                        help='Direktori keluaran laporan (default: benchmark_results)')
    parser.add_argument('--kms-url', default=None,
                        help='Gunakan KMS HTTP untuk envelope encryption, mis. http://127.0.0.1:5001')
    parser.add_argument('--scan-dir', action='append', default=None,
                        help='Direktori tambahan untuk scan zero-footprint (boleh berulang)')
    parser.add_argument('--timeout', type=float, default=None,
                        help='Timeout per iterasi dalam detik (default: otomatis per ukuran)')
    parser.add_argument('--rlimit-mb', type=int, default=0,
                        help='Batas virtual memory per worker (RLIMIT_AS), 0 = nonaktif')
    parser.add_argument('--cv-threshold', type=float, default=CV_THRESHOLD_PCT,
                        help='Ambang CV dalam persen (default: 5)')
    parser.add_argument('--seed', type=int, default=12345, help='Seed generator file dummy')
    parser.add_argument('--cleanup', action='store_true',
                        help='Hapus direktori fixture setelah benchmark selesai')
    args = parser.parse_args(argv)

    if not args.sizes or any(size <= 0 for size in args.sizes):
        parser.error('--sizes harus berisi angka MB > 0')
    if args.iterations <= 0:
        parser.error('--iterations harus > 0')
    if args.warmup < 0:
        parser.error('--warmup tidak boleh negatif')
    if args.chunk_kb <= 0:
        parser.error('--chunk-kb harus > 0')
    return args


def preflight_kms(kms_url):
    import requests

    try:
        response = requests.get(f'{kms_url.rstrip("/")}/kms/health', timeout=3)
        response.raise_for_status()
        payload = response.json()
        return payload.get('status') == 'ok'
    except (requests.RequestException, ValueError):
        return False


def main(argv=None):
    args = parse_args(argv)
    started_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    sizes = sorted(set(args.sizes))
    scenarios = ['chunked', 'inmemory']
    chunk_size = args.chunk_kb * 1024

    workdir = Path(args.workdir).resolve()
    fixtures_dir = workdir / 'fixtures'
    iterations_root = workdir / 'iterations'
    run_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir = Path(args.output).resolve() / run_id

    workdir.mkdir(parents=True, exist_ok=True)
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    iterations_root.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    required_bytes = sum(sizes) * MiB + max(sizes) * MiB * 2 + 256 * MiB
    free_bytes = shutil.disk_usage(workdir).free
    if free_bytes < required_bytes:
        print(
            f'[FATAL] Ruang disk tidak cukup. Butuh ~{required_bytes / MiB:.0f} MB, '
            f'tersedia {free_bytes / MiB:.0f} MB di {workdir}.',
            file=sys.stderr,
        )
        return 2

    if args.kms_url and not preflight_kms(args.kms_url):
        print(f'[FATAL] KMS tidak dapat dihubungi di {args.kms_url}/kms/health', file=sys.stderr)
        return 2

    ram_mb = total_ram_mb()
    if ram_mb and max(sizes) * 3 > ram_mb:
        print(
            f'[PERINGATAN] Skenario in-memory {size_label(max(sizes))} berpotensi OOM: '
            f'perkiraan peak ~{max(sizes) * 3:.0f} MB, RAM tersedia ~{ram_mb:.0f} MB. '
            'OOM akan dicatat sebagai flag, bukan dihentikan.',
            flush=True,
        )

    extra_scan_dirs = []
    if args.scan_dir:
        extra_scan_dirs = [Path(item).resolve() for item in args.scan_dir]
    else:
        default_uploads = BASE_DIR / 'uploads'
        if default_uploads.exists():
            extra_scan_dirs.append(default_uploads)

    print('=' * 78)
    print('BENCHMARK ENKRIPSI: CHUNKED-STREAMING + ENVELOPE vs IN-MEMORY BUFFERING')
    print('=' * 78)
    print(f'Ukuran          : {", ".join(size_label(size) for size in sizes)}')
    print(f'Iterasi         : {args.iterations} (+ {args.warmup} warm-up)')
    print(f'Chunk streaming : {args.chunk_kb} KB')
    print(f'Envelope        : {"KMS HTTP " + args.kms_url if args.kms_url else "KEK lokal (simulasi KMS)"}')
    print(f'Ambang CV       : {args.cv_threshold:g}%')
    print(f'Workdir         : {workdir}')
    print(f'Output          : {output_dir}')
    print(f'Scan residu     : {iterations_root}, ' + ', '.join(str(item) for item in extra_scan_dirs))
    print(f'RAM terdeteksi  : {ram_mb:.0f} MB' if ram_mb else 'RAM terdeteksi  : tidak diketahui')
    print('=' * 78, flush=True)

    print('\n[1/3] Menyiapkan file dummy...', flush=True)
    fixtures = {}
    for size in sizes:
        size_bytes = size * MiB
        path = fixtures_dir / f'dummy_{size}MB.bin'
        created = generate_fixture(path, size_bytes, args.seed)
        digest = sha256_file(path)
        fixtures[size] = {'path': path, 'bytes': size_bytes, 'sha256': digest}
        status = 'dibuat' if created else 'dipakai ulang'
        print(f'  - {size_label(size):>7}: {path.name} ({status}) sha256={digest[:16]}…', flush=True)

    context = mp.get_context('spawn')
    raw_rows = []
    groups = []

    for size in sizes:
        fixture = fixtures[size]
        timeout = args.timeout or max(180.0, size * 0.5)
        print(f'\n[2/3] Ukuran {size_label(size)} (timeout {timeout:.0f} s/iterasi)', flush=True)

        for warmup_index in range(1, args.warmup + 1):
            for scenario in scenarios:
                task = {
                    'scenario': scenario,
                    'iteration': 0,
                    'size_mb': size,
                    'size_bytes': fixture['bytes'],
                    'source': str(fixture['path']),
                    'iteration_dir': str(iterations_root / f'size_{size}MB_warmup_{warmup_index}_{scenario}'),
                    'chunk_size': chunk_size,
                    'kms_url': args.kms_url,
                    'rlimit_mb': args.rlimit_mb,
                }
                row = run_iteration(
                    context, task, fixture['sha256'], extra_scan_dirs, timeout,
                    f'{scenario} warm-up {warmup_index}',
                )
                print(
                    f'  [warm-up] {scenario:<8} {size_label(size):>7} '
                    f'status={row["status"]}',
                    flush=True,
                )

        rows_for_size = []
        for iteration in range(1, args.iterations + 1):
            for scenario in scenarios:
                task = {
                    'scenario': scenario,
                    'iteration': iteration,
                    'size_mb': size,
                    'size_bytes': fixture['bytes'],
                    'source': str(fixture['path']),
                    'iteration_dir': str(iterations_root / f'size_{size}MB_iter_{iteration:02d}_{scenario}'),
                    'chunk_size': chunk_size,
                    'kms_url': args.kms_url,
                    'rlimit_mb': args.rlimit_mb,
                }
                row = run_iteration(
                    context, task, fixture['sha256'], extra_scan_dirs, timeout,
                    f'{scenario} iterasi {iteration}',
                )
                raw_rows.append(row)
                rows_for_size.append(row)

                if row['status'] == 'ok':
                    print(
                        f'  iter {iteration:02d}/{args.iterations} {scenario:<8} '
                        f'{size_label(size):>7} latensi={row["latency_s"]:.3f}s '
                        f'peak={row["peak_rss_mb"]:.1f}MB throughput={row["throughput_mbps"]:.1f}MB/s '
                        f'integritas={"OK" if row["integrity_ok"] else "GAGAL"} '
                        f'residu={"ada" if not row["zero_footprint"] else "bersih"}',
                        flush=True,
                    )

        for scenario in scenarios:
            scenario_rows = [row for row in rows_for_size if row['scenario'] == scenario]
            groups.append(
                aggregate(scenario_rows, scenario, size, args.iterations, args.cv_threshold)
            )

    print('\n[3/3] Menulis laporan...', flush=True)
    raw_path = output_dir / 'raw.csv'
    summary_path = output_dir / 'summary.csv'
    report_path = output_dir / 'report.json'
    markdown_path = output_dir / 'report.md'

    write_csv(raw_path, RAW_FIELDS, raw_rows)
    write_csv(summary_path, SUMMARY_FIELDS, groups)

    metadata = {
        'started_at': started_at,
        'platform': f'{sys.platform} {os.uname().machine if hasattr(os, "uname") else ""}'.strip(),
        'python': sys.version.split()[0],
        'cpu_count': os.cpu_count(),
        'ram_mb': round(ram_mb, 1) if ram_mb else None,
        'sizes_mb': sizes,
        'iterations': args.iterations,
        'warmup': args.warmup,
        'chunk_kb': args.chunk_kb,
        'envelope_mode': f'kms:{args.kms_url}' if args.kms_url else 'local-kek',
        'cv_threshold_pct': args.cv_threshold,
        'workdir': str(workdir),
        'scan_dirs': [str(iterations_root), *[str(item) for item in extra_scan_dirs]],
        'fixtures': {
            str(size): {'path': str(info['path']), 'sha256': info['sha256'], 'bytes': info['bytes']}
            for size, info in fixtures.items()
        },
        'groups': groups,
        'raw': raw_rows,
    }
    with open(report_path, 'w', encoding='utf-8') as handle:
        json.dump(metadata, handle, indent=2, ensure_ascii=False)

    with open(markdown_path, 'w', encoding='utf-8') as handle:
        handle.write(build_markdown(groups, metadata))

    print_summary_table(groups)
    print(f'\nLaporan tersimpan di: {output_dir}')
    print(f'  - {raw_path.name} ({len(raw_rows)} baris)')
    print(f'  - {summary_path.name} ({len(groups)} grup)')
    print(f'  - {report_path.name}')
    print(f'  - {markdown_path.name}')

    if args.cleanup:
        shutil.rmtree(fixtures_dir, ignore_errors=True)
        print(f'Fixture dihapus: {fixtures_dir}')
    else:
        print(f'Fixture disimpan untuk pemakaian ulang: {fixtures_dir}')

    flagged = [group for group in groups if group['status'] == 'ERROR']
    if flagged:
        print('\n[HASIL] ERROR terdeteksi pada grup berikut:', file=sys.stderr)
        for group in flagged:
            print(
                f'  - {group["scenario"]} / {group["size_label"]}: {", ".join(group["flags"])}',
                file=sys.stderr,
            )
        return 1
    print('\n[HASIL] Semua grup lulus kriteria (CV <= ambang, tanpa crash/OOM/residu).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
