#!/usr/bin/env python3
"""Uji isolasi kunci utama / KEK (variabel Y5) dengan simulasi full-server breach.

Langkah pengujian:
  1. Jalankan KMS dengan KEK uji yang diketahui nilainya, dan aplikasi web terisolasi.
  2. Unggah berkas dummy (membuat DEK baru yang dibungkus KEK oleh KMS).
  3. Pindai memori proses web: KEK tidak boleh ada.
  4. Pindai memori proses KMS sebagai kontrol positif: KEK harus ada.
  5. Pindai berkas di disk (direktori kerja + proyek): KEK tidak boleh ada.
  6. Simulasi breach: matikan KMS dan jalankan ulang dengan KEK berbeda;
     arsip harus gagal didekripsi (fail-safe).

Nilai Y5:
  1 = KEK terisolasi di KMS (tidak ada di memori web / disk)
  0 = KEK terekstrasilitasi dari lingkungan server web

Contoh:
  python3 pengujian/uji_isolasi_kunci.py
  python3 pengujian/uji_isolasi_kunci.py --size 10 --iterations 3
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    BASE_DIR,
    DEFAULT_DUMMY_DIR,
    free_port,
    resolve_dummy,
    scan_berkas_untuk_bytes,
    scan_memori,
    sha256_file,
    siapkan_workspace,
    size_label,
    start_kms,
    start_web,
)


def unggah(port, path, nama):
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


def unduh_status(port, file_id):
    with requests.get(f'http://127.0.0.1:{port}/download/{file_id}', stream=True, timeout=1800) as resp:
        for _ in resp.iter_content(chunk_size=1024 * 1024):
            pass
        return resp.status_code


def baca_dek_terbungkus(database_file, file_id):
    with sqlite3.connect(database_file) as koneksi:
        koneksi.row_factory = sqlite3.Row
        row = koneksi.execute(
            'SELECT encrypted_dek, nonce_kek, filename FROM dokumen WHERE id = ?', (file_id,)
        ).fetchone()
    return dict(row) if row else {}


def jalankan_iterasi(args, workspace, web, kms, kek_hex, fixture, nomor):
    nama_uji = f'uji-isolasi-kunci-{os.urandom(6).hex()}{fixture["path"].suffix}'
    respon = unggah(web.port, fixture['path'], nama_uji)
    if respon.status_code != 200:
        raise RuntimeError(f'Unggahan gagal (HTTP {respon.status_code}): {respon.text[:300]}')
    file_id = respon.json()['id']

    waktu_tunggu = 0.0
    while waktu_tunggu < 30.0:
        metadata = baca_dek_terbungkus(workspace['database'], file_id)
        if metadata:
            break
        time.sleep(0.2)
        waktu_tunggu += 0.2

    baseline_status = unduh_status(web.port, file_id)

    needle = {
        'kek': bytes.fromhex(kek_hex),
        'nama_berkas': nama_uji.encode('utf-8'),
        'dek_terbungkus': metadata.get('encrypted_dek', '').encode('utf-8'),
    }
    hasil_memori_web = scan_memori(web.pid, needle)
    hasil_memori_kms = scan_memori(kms.pid, {'kek': needle['kek']})
    hasil_disk = scan_berkas_untuk_bytes(
        [workspace['root'], BASE_DIR], {'kek': needle['kek']}
    )

    return {
        'iterasi': nomor,
        'berkas_uji': fixture['path'].name,
        'ukuran_mb': args.size,
        'nama_unggahan': nama_uji,
        'file_id': file_id,
        'dek_terbungkus_di_database': bool(metadata.get('encrypted_dek')),
        'nonce_kek_di_database': bool(metadata.get('nonce_kek')),
        'unduh_sebelum_breach': baseline_status,
        'kek_di_memori_web': hasil_memori_web['kek'],
        'kek_di_memori_kms': hasil_memori_kms['kek'],
        'kek_di_disk': hasil_disk['kek'],
        'kontrol_nama_berkas_di_memori_web': hasil_memori_web['nama_berkas'],
        'kontrol_dek_terbungkus_di_memori_web': hasil_memori_web['dek_terbungkus'],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Uji isolasi KEK (Y5) + simulasi full-server breach.')
    parser.add_argument('--size', type=int, default=10, help='Ukuran berkas uji dalam MB')
    parser.add_argument('--dummy-dir', default=str(DEFAULT_DUMMY_DIR), help='Direktori file dummy')
    parser.add_argument('--ext', default='pdf', help='Ekstensi file dummy (default: pdf)')
    parser.add_argument('--iterations', type=int, default=1, help='Jumlah pengulangan (default: 1)')
    parser.add_argument('--output', default='hasil_pengujian/isolasi_kunci',
                        help='Direktori keluaran')
    parser.add_argument('--app-module', default='dummy_web',
                        help='Modul aplikasi web yang diuji (default: dummy_web)')
    args = parser.parse_args(argv)

    fixture_path = resolve_dummy(args.dummy_dir, args.size, args.ext)
    fixture = {'path': fixture_path, 'sha256': sha256_file(fixture_path)}
    kek_hex = os.urandom(32).hex()
    kek_rotasi_hex = os.urandom(32).hex()

    run_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir = Path(args.output).resolve() / run_id
    workspace = siapkan_workspace(output_dir / 'kerja')

    print('=' * 78)
    print('UJI ISOLASI KUNCI (Y5) - SIMULASI FULL-SERVER BREACH')
    print('=' * 78)
    print(f'Berkas uji      : {fixture_path} ({size_label(args.size)})')
    print(f'Iterasi         : {args.iterations}')
    print(f'KEK uji         : {kek_hex[:16]}... (32 byte, hanya di memori KMS)')
    print(f'Output          : {output_dir}')
    print('=' * 78, flush=True)

    kms_port, web_port = free_port(), free_port()
    kms = start_kms(kms_port, workspace['logs'] / 'kms.log', kek_hex=kek_hex)
    web = start_web(
        web_port,
        workspace['logs'] / 'web.log',
        kms_url=f'http://127.0.0.1:{kms_port}',
        tmpdir=workspace['tmp'],
        upload_dir=workspace['uploads'],
        database_file=workspace['database'],
        app_module=args.app_module,
        kms_token=kms.token,
    )

    hasil = []
    status_setelah_rotasi = None
    try:
        for nomor in range(1, args.iterations + 1):
            print(f'\nIterasi {nomor}/{args.iterations}...', flush=True)
            baris = jalankan_iterasi(args, workspace, web, kms, kek_hex, fixture, nomor)
            hasil.append(baris)
            print(f'  unduh sebelum breach      : HTTP {baris["unduh_sebelum_breach"]}')
            print(f'  KEK di memori web         : {len(baris["kek_di_memori_web"])} lokasi')
            print(f'  KEK di memori KMS         : {len(baris["kek_di_memori_kms"])} lokasi (kontrol positif)')
            print(f'  KEK di disk               : {len(baris["kek_di_disk"])} berkas')
            print(f'  kontrol nama berkas di web: '
                  f'{len(baris["kontrol_nama_berkas_di_memori_web"])} lokasi', flush=True)

        file_id = hasil[-1]['file_id']
        print('\nSimulasi breach: KMS dimatikan dan dijalankan ulang dengan KEK berbeda...', flush=True)
        kms.stop()
        waktu = time.monotonic()
        kms = start_kms(kms_port, workspace['logs'] / 'kms_rotasi.log',
                        kek_hex=kek_rotasi_hex, token=kms.token)
        status_setelah_rotasi = unduh_status(web.port, file_id)
        durasi = time.monotonic() - waktu
        print(
            f'  unduh setelah KEK berubah : HTTP {status_setelah_rotasi} '
            f'(KMS siap dalam {durasi:.2f}s)',
            flush=True,
        )
    finally:
        web.stop()
        kms.stop()

    semua_web_bersih = all(not item['kek_di_memori_web'] for item in hasil)
    semua_kms_positif = all(item['kek_di_memori_kms'] for item in hasil)
    semua_disk_bersih = all(not item['kek_di_disk'] for item in hasil)
    unduh_normal = all(item['unduh_sebelum_breach'] == 200 for item in hasil)
    gagal_setelah_rotasi = status_setelah_rotasi not in (200, None)
    y5 = 1 if (semua_web_bersih and semua_kms_positif and semua_disk_bersih) else 0

    laporan = {
        'waktu': datetime.now().isoformat(timespec='seconds'),
        'berkas_uji': str(fixture_path),
        'sha256_berkas_uji': fixture['sha256'],
        'ukuran_mb': args.size,
        'iterasi': args.iterations,
        'variabel': 'Y5 - Status Isolasi Kunci (KEK)',
        'kek_hex_uji': kek_hex,
        'hasil': hasil,
        'ringkasan': {
            'kek_absen_di_memori_web': semua_web_bersih,
            'kek_ada_di_memori_kms': semua_kms_positif,
            'kek_absen_di_disk': semua_disk_bersih,
            'unduh_normal_sebelum_breach': unduh_normal,
            'status_unduh_setelah_rotasi_kek': status_setelah_rotasi,
            'gagal_didekripsi_setelah_rotasi': gagal_setelah_rotasi,
        },
        'y5_isolasi_kunci': y5,
    }
    laporan_path = output_dir / 'hasil_isolasi_kunci.json'
    laporan_path.write_text(json.dumps(laporan, indent=2, ensure_ascii=False), encoding='utf-8')

    print('\n' + '=' * 78)
    print(f'KEK absen di memori web   : {"YA" if semua_web_bersih else "TIDAK"}')
    print(f'KEK ada di memori KMS     : {"YA" if semua_kms_positif else "TIDAK"}')
    print(f'KEK absen di disk         : {"YA" if semua_disk_bersih else "TIDAK"}')
    print(f'Arsip gagal didekripsi setelah KEK berubah : '
          f'{"YA" if gagal_setelah_rotasi else "TIDAK"}')
    print(f'HASIL Y5 : {y5} ({"KEK terisolasi" if y5 else "KEK terekstrasilitasi"})')
    print(f'Laporan  : {laporan_path}')
    print('=' * 78)
    return 0 if y5 else 1


if __name__ == '__main__':
    sys.exit(main())
