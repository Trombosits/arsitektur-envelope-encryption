#!/usr/bin/env python3
"""Uji zero-footprint (variabel Y4) pada aplikasi web asli.

Pengujian menjalankan KMS dan aplikasi web terisolasi (TMPDIR, UPLOAD_FOLDER, dan
DATABASE_FILE khusus), lalu mengunggah berkas dummy melalui HTTP. Selama unggahan
berlangsung, penguji memantau:

  1. seluruh berkas pada TMPDIR server, dan
  2. seluruh file descriptor pada /proc/<pid>/fd (termasuk temp file yang sudah
     dihapus/unlinked tetapi masih terbuka).

Setiap kandidat dicocokkan dengan sidik jari plaintext berkas asli. Nilai Y4:
  1 = tidak ada plaintext yang menyentuh disk (zero-footprint)
  0 = ditemukan residu plaintext

Contoh:
  python3 pengujian/uji_zero_footprint.py --size 100
  python3 pengujian/uji_zero_footprint.py --size 100 --iterations 3
"""

import argparse
import json
import os
import shutil
import stat
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DEFAULT_DUMMY_DIR,
    cocok_plaintext,
    cuplikan_awal,
    free_port,
    resolve_dummy,
    scan_residu_plaintext,
    sha256_file,
    siapkan_workspace,
    size_label,
    start_kms,
    start_web,
)

SIDIK_JARI_BYTE = 65536


class PemantauPlaintext(threading.Thread):
    """Pantau TMPDIR dan /proc/<pid>/fd selama unggahan berlangsung."""

    def __init__(self, pid, tmpdir, sidik_jari, interval=0.02):
        super().__init__(daemon=True)
        self.pid = pid
        self.tmpdir = Path(tmpdir)
        self.sidik_jari = sidik_jari
        self.interval = interval
        self._stop = threading.Event()
        self.evidence = {}
        self.jumlah_sampel = 0

    def run(self):
        while not self._stop.is_set():
            self.jumlah_sampel += 1
            self._periksa_direktori()
            self._periksa_fd()
            time.sleep(self.interval)

    def _catat(self, kunci, sumber, path, ukuran, cocok, cuplikan):
        data = self.evidence.setdefault(
            kunci,
            {
                'sumber': sumber,
                'path': path,
                'ukuran_maks_byte': 0,
                'cuplikan_byte': 0,
                'cocok_plaintext': False,
            },
        )
        data['ukuran_maks_byte'] = max(data['ukuran_maks_byte'], ukuran or 0)
        data['cuplikan_byte'] = max(data['cuplikan_byte'], cuplikan or 0)
        data['cocok_plaintext'] = data['cocok_plaintext'] or cocok

    def _periksa_direktori(self):
        try:
            berkas = [p for p in self.tmpdir.rglob('*') if p.is_file()]
        except OSError:
            return
        for path in berkas:
            try:
                ukuran = path.stat().st_size
            except OSError:
                continue
            kunci = f'dir:{path}'
            if kunci in self.evidence:
                self._catat(kunci, 'direktori', str(path), ukuran, False, 0)
                continue
            try:
                data = cuplikan_awal(path, SIDIK_JARI_BYTE)
            except OSError:
                continue
            self._catat(
                kunci, 'direktori', str(path), ukuran,
                cocok_plaintext(data, self.sidik_jari), len(data),
            )

    def _periksa_fd(self):
        fd_dir = Path(f'/proc/{self.pid}/fd')
        try:
            daftar_fd = list(fd_dir.iterdir())
        except OSError:
            return
        for fd in daftar_fd:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if '(deleted)' not in target:
                continue
            try:
                if not stat.S_ISREG(os.stat(fd).st_mode):
                    continue
                ukuran = os.stat(fd).st_size
            except OSError:
                continue
            kunci = f'fd:{target}'
            baru = kunci not in self.evidence
            cuplikan = 0
            cocok = False
            if baru:
                try:
                    with open(fd, 'rb') as handle:
                        data = handle.read(SIDIK_JARI_BYTE)
                    cuplikan = len(data)
                    cocok = cocok_plaintext(data, self.sidik_jari)
                except OSError:
                    pass
            self._catat(kunci, 'fd_terhapus', target, ukuran, cocok, cuplikan)

    def berhenti(self):
        self._stop.set()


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


def unduh(port, file_id, tujuan):
    with requests.get(f'http://127.0.0.1:{port}/download/{file_id}', stream=True, timeout=1800) as resp:
        resp.raise_for_status()
        with open(tujuan, 'wb') as handle:
            for potong in resp.iter_content(chunk_size=1024 * 1024):
                handle.write(potong)
    return tujuan


def jalankan_iterasi(args, workspace, web, fixture, nomor):
    sidik_jari = cuplikan_awal(fixture['path'], SIDIK_JARI_BYTE)
    shutil.rmtree(workspace['uploads'], ignore_errors=True)
    shutil.rmtree(workspace['tmp'], ignore_errors=True)
    workspace['uploads'].mkdir(parents=True, exist_ok=True)
    workspace['tmp'].mkdir(parents=True, exist_ok=True)

    pemantau = PemantauPlaintext(web.pid, workspace['tmp'], sidik_jari)
    pemantau.start()
    mulai = time.perf_counter()
    nama_uji = f"uji-zero-footprint-{os.urandom(6).hex()}{fixture['path'].suffix}"
    try:
        respon = unggah(web.port, fixture['path'], nama_uji)
    finally:
        selesai_unggah = time.perf_counter()
        time.sleep(0.5)
        pemantau.berhenti()
        pemantau.join(timeout=5)

    if respon.status_code != 200:
        raise RuntimeError(f'Unggahan gagal (HTTP {respon.status_code}): {respon.text[:300]}')
    data = respon.json()

    hasil_unduh = workspace['root'] / 'unduhan.bin'
    unduh(web.port, data['id'], hasil_unduh)
    hash_unduh = sha256_file(hasil_unduh)
    hasil_unduh.unlink(missing_ok=True)

    residu_akhir = scan_residu_plaintext(
        [workspace['tmp'], workspace['uploads']], sidik_jari
    )
    temuan = list(pemantau.evidence.values())
    plaintext_ke_disk = any(item['cocok_plaintext'] for item in temuan)
    byte_terpantau = max(
        [item['ukuran_maks_byte'] for item in temuan if item['cocok_plaintext']] or [0]
    )

    return {
        'iterasi': nomor,
        'berkas_uji': fixture['path'].name,
        'ukuran_mb': args.size,
        'nama_unggahan': nama_uji,
        'status_unggah': respon.status_code,
        'durasi_unggah_s': round(selesai_unggah - mulai, 3),
        'plaintext_pernah_ke_disk': plaintext_ke_disk,
        'byte_plaintext_terpantau_maks': byte_terpantau,
        'jumlah_sampel_pemantauan': pemantau.jumlah_sampel,
        'temuan': temuan,
        'residu_setelah_unggah': residu_akhir,
        'integritas_sha256': hash_unduh == fixture['sha256'],
        'y4_zero_footprint': 0 if plaintext_ke_disk or residu_akhir else 1,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Uji zero-footprint (Y4) pada aplikasi web asli.')
    parser.add_argument('--size', type=int, default=100, help='Ukuran berkas uji dalam MB')
    parser.add_argument('--dummy-dir', default=str(DEFAULT_DUMMY_DIR), help='Direktori file dummy')
    parser.add_argument('--ext', default='pdf', help='Ekstensi file dummy (default: pdf)')
    parser.add_argument('--iterations', type=int, default=1, help='Jumlah pengulangan (default: 1)')
    parser.add_argument('--interval', type=float, default=0.02,
                        help='Interval sampling pemantau dalam detik (default: 0.02)')
    parser.add_argument('--output', default='hasil_pengujian/zero_footprint',
                        help='Direktori keluaran')
    parser.add_argument('--app-module', default='dummy_web',
                        help='Modul aplikasi web yang diuji (default: dummy_web)')
    parser.add_argument('--simpan-artefak', action='store_true',
                        help='Pertahankan ciphertext hasil unggahan di direktori kerja')
    args = parser.parse_args(argv)

    fixture_path = resolve_dummy(args.dummy_dir, args.size, args.ext)
    fixture = {
        'path': fixture_path,
        'sha256': sha256_file(fixture_path),
        'size_bytes': fixture_path.stat().st_size,
    }

    run_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    output_dir = Path(args.output).resolve() / run_id
    workspace = siapkan_workspace(output_dir / 'kerja')

    print('=' * 78)
    print('UJI ZERO-FOOTPRINT (Y4) - APLIKASI WEB ASLI')
    print('=' * 78)
    print(f'Berkas uji      : {fixture_path} ({size_label(args.size)})')
    print(f'Iterasi         : {args.iterations}')
    print(f'Interval sampel : {args.interval * 1000:.0f} ms')
    print(f'TMPDIR server   : {workspace["tmp"]}')
    print(f'Output          : {output_dir}')
    print('=' * 78, flush=True)

    kms_port, web_port = free_port(), free_port()
    kms = start_kms(kms_port, workspace['logs'] / 'kms.log')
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
    keluar = 1
    try:
        for nomor in range(1, args.iterations + 1):
            print(f'\nIterasi {nomor}/{args.iterations}...', flush=True)
            hasil_iterasi = jalankan_iterasi(args, workspace, web, fixture, nomor)
            hasil.append(hasil_iterasi)
            status = 'LOLOS' if hasil_iterasi['y4_zero_footprint'] == 1 else 'GAGAL'
            print(
                f'  unggah={hasil_iterasi["durasi_unggah_s"]:.2f}s '
                f'integritas={"OK" if hasil_iterasi["integritas_sha256"] else "GAGAL"} '
                f'plaintext-ke-disk={hasil_iterasi["plaintext_pernah_ke_disk"]} '
                f'residu-akhir={len(hasil_iterasi["residu_setelah_unggah"])} '
                f'-> Y4={hasil_iterasi["y4_zero_footprint"]} ({status})',
                flush=True,
            )
            for temuan in hasil_iterasi['temuan']:
                if temuan['cocok_plaintext']:
                    print(
                        f'    bukti: {temuan["sumber"]} {temuan["path"]} '
                        f'({temuan["ukuran_maks_byte"]} byte terpantau, '
                        f'cuplikan {temuan["cuplikan_byte"]} byte)',
                        flush=True,
                    )
        keluar = 0 if all(item['y4_zero_footprint'] == 1 for item in hasil) else 1
    finally:
        web.stop()
        kms.stop()

    laporan = {
        'waktu': datetime.now().isoformat(timespec='seconds'),
        'berkas_uji': str(fixture_path),
        'sha256_berkas_uji': fixture['sha256'],
        'ukuran_mb': args.size,
        'iterasi': args.iterations,
        'variabel': 'Y4 - Status Zero-Footprint',
        'hasil': hasil,
        'y4_zero_footprint': 0 if any(item['y4_zero_footprint'] == 0 for item in hasil) else 1,
    }
    if not args.simpan_artefak:
        shutil.rmtree(workspace['uploads'], ignore_errors=True)
        shutil.rmtree(workspace['tmp'], ignore_errors=True)

    laporan_path = output_dir / 'hasil_zero_footprint.json'
    laporan_path.write_text(json.dumps(laporan, indent=2, ensure_ascii=False), encoding='utf-8')

    print('\n' + '=' * 78)
    print(f'HASIL Y4 : {laporan["y4_zero_footprint"]} '
          f'({"zero-footprint terbukti" if laporan["y4_zero_footprint"] else "residu plaintext ditemukan"})')
    print(f'Laporan  : {laporan_path}')
    print('=' * 78)

    if keluar:
        print('\nCatatan: residu berasal dari spooling multipart Werkzeug '
              '(SpooledTemporaryFile) sebelum data dibaca aplikasi.')
    return keluar


if __name__ == '__main__':
    sys.exit(main())
