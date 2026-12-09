"""Utilitas bersama untuk pengujian proposal Envelope Encryption + Chunked-Streaming."""

import hashlib
import os
import secrets
import socket
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MiB = 1024 * 1024
BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DUMMY_DIR = BASE_DIR.parent / 'Dummy_File'


# ==========================================
# 1. UTILITAS UMUM
# ==========================================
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


def resolve_dummy(dummy_dir, size_mb, ext='pdf'):
    """Cari file dummy berukuran tertentu, mis. 10MB.pdf atau 1GB.pdf."""
    dummy_dir = Path(dummy_dir)
    names = []
    if size_mb % 1024 == 0:
        names.append(f'{size_mb // 1024}GB.{ext}')
    names.append(f'{size_mb}MB.{ext}')
    for name in names:
        path = dummy_dir / name
        if path.is_file():
            return path
    tersedia = sorted(p.name for p in dummy_dir.glob(f'*.{ext}'))
    raise FileNotFoundError(
        f'File dummy {names[0]} tidak ditemukan di {dummy_dir}. Tersedia: {", ".join(tersedia)}'
    )


def daftar_ukuran_tersedia(dummy_dir, ext='pdf'):
    ukuran = []
    for path in Path(dummy_dir).glob(f'*.{ext}'):
        stem = path.stem.upper()
        try:
            if stem.endswith('GB'):
                ukuran.append(int(stem[:-2]) * 1024)
            elif stem.endswith('MB'):
                ukuran.append(int(stem[:-2]))
        except ValueError:
            continue
    return sorted(set(ukuran))


def available_ram_mb():
    try:
        with open('/proc/meminfo') as handle:
            for line in handle:
                if line.startswith('MemAvailable:'):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return None


def peak_rss_mb(pid):
    """Peak RSS proses (VmHWM) dalam MB, atau None bila /proc tidak terbaca."""
    try:
        with open(f'/proc/{pid}/status') as handle:
            for line in handle:
                if line.startswith('VmHWM:'):
                    return int(line.split()[1]) / 1024.0
    except (OSError, ValueError):
        pass
    return None


def reset_peak_rss(pid):
    """Reset VmHWM proses ke RSS saat ini lewat /proc/<pid>/clear_refs."""
    try:
        with open(f'/proc/{pid}/clear_refs', 'w') as handle:
            handle.write('5')
        return True
    except OSError:
        return False


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_http(url, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as response:
                if 200 <= response.status < 500:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.1)
    return False


def descriptive(values):
    bersih = [v for v in values if v is not None]
    if not bersih:
        return {'n': 0, 'mean': None, 'min': None, 'max': None, 'sd': None, 'cv_pct': None}
    rata = statistics.fmean(bersih)
    sd = statistics.stdev(bersih) if len(bersih) > 1 else 0.0
    return {
        'n': len(bersih),
        'mean': rata,
        'min': min(bersih),
        'max': max(bersih),
        'sd': sd,
        'cv_pct': (sd / rata * 100.0) if rata else None,
    }


# ==========================================
# 2. SERVER (KMS & APLIKASI WEB)
# ==========================================
KMS_CODE = (
    "import os, kms\n"
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
    "if os.environ.get('TEST_KEK_HEX'):\n"
    "    kms.KEK_MASTER_KEY = bytes.fromhex(os.environ['TEST_KEK_HEX'])\n"
    "    kms.kms_cipher = AESGCM(kms.KEK_MASTER_KEY)\n"
    "kms.app.run(host='127.0.0.1', port=int(os.environ['PORT']), debug=False)\n"
)


def web_code(app_module='dummy_web'):
    return (
        "import os\n"
        "if os.environ.get('RLIMIT_MB'):\n"
        "    import resource\n"
        "    _batas = int(os.environ['RLIMIT_MB']) * 1024 * 1024\n"
        "    resource.setrlimit(resource.RLIMIT_AS, (_batas, _batas))\n"
        f"import {app_module}\n"
        f"{app_module}.init_db()\n"
        f"{app_module}.app.run(host='127.0.0.1', port=int(os.environ['PORT']), "
        "debug=False, threaded=True)\n"
    )


WEB_CODE = web_code()


class Server:
    """Proses server terisolasi dengan log sendiri."""

    def __init__(self, nama, kode, port, env, log_path):
        self.nama = nama
        self.port = port
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log = open(self.log_path, 'wb')
        self.proc = subprocess.Popen(
            [sys.executable, '-c', kode],
            cwd=BASE_DIR,
            env=env,
            stdout=self._log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    @property
    def pid(self):
        return self.proc.pid

    def alive(self):
        return self.proc.poll() is None

    def tail(self, baris=1500):
        try:
            return self.log_path.read_text(errors='replace')[-baris:]
        except OSError:
            return ''

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except KeyboardInterrupt:
                    self.proc.kill()
            except KeyboardInterrupt:
                self.proc.kill()
                try:
                    self.proc.wait(timeout=5)
                except KeyboardInterrupt:
                    pass
        try:
            self._log.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()


def _env_dasar():
    env = dict(os.environ)
    env['PYTHONUNBUFFERED'] = '1'
    return env


def start_kms(port, log_path, kek_hex=None, token=None):
    token = token or secrets.token_hex(32)
    env = dict(_env_dasar(), PORT=str(port), KMS_TOKEN=token)
    if kek_hex:
        env['TEST_KEK_HEX'] = kek_hex
    server = Server('kms', KMS_CODE, port, env, log_path)
    server.token = token
    try:
        if not wait_http(f'http://127.0.0.1:{port}/kms/health'):
            detail = server.tail(800)
            raise RuntimeError(f'KMS gagal siap pada port {port}.\n{detail}')
    except BaseException:
        server.stop()
        raise
    return server


def start_web(port, log_path, kms_url, tmpdir, upload_dir, database_file,
              app_module='dummy_web', rlimit_mb=0, kms_token=None):
    env = dict(
        _env_dasar(),
        PORT=str(port),
        KMS_URL=kms_url,
        TMPDIR=str(tmpdir),
        UPLOAD_FOLDER=str(upload_dir),
        DATABASE_FILE=str(database_file),
    )
    if kms_token:
        env['KMS_TOKEN'] = kms_token
    if rlimit_mb:
        env['RLIMIT_MB'] = str(int(rlimit_mb))
    server = Server('web', web_code(app_module), port, env, log_path)
    try:
        if not wait_http(f'http://127.0.0.1:{port}/'):
            detail = server.tail(1500)
            raise RuntimeError(f'Aplikasi web gagal siap pada port {port}.\n{detail}')
    except BaseException:
        server.stop()
        raise
    return server


def siapkan_workspace(root):
    root = Path(root)
    tmpdir = root / 'tmp'
    uploads = root / 'uploads'
    logs = root / 'logs'
    for path in (tmpdir, uploads, logs):
        path.mkdir(parents=True, exist_ok=True)
    return {
        'root': root,
        'tmp': tmpdir,
        'uploads': uploads,
        'logs': logs,
        'database': root / 'uji.db',
    }


# ==========================================
# 3. FORENSIK: RESIDU DISK & ISI MEMORI
# ==========================================
def cuplikan_awal(path, jumlah=65536):
    """Ambil potongan awal berkas sebagai sidik jari plaintext."""
    with open(path, 'rb') as handle:
        return handle.read(jumlah)


def cocok_plaintext(data, sidik_jari, panjang=4096):
    return bool(data) and data[:panjang] == sidik_jari[:panjang]


def scan_residu_plaintext(direktori, sidik_jari, suffix_aman=('.enc',)):
    """Cari berkas di direktori yang bukan ciphertext atau mengandung sidik jari plaintext."""
    temuan = []
    for direktori in direktori:
        root = Path(direktori)
        if not root.exists():
            continue
        for path in root.rglob('*'):
            if not path.is_file():
                continue
            try:
                data = cuplikan_awal(path)
            except OSError:
                continue
            alasan = []
            if not path.name.lower().endswith(suffix_aman):
                alasan.append('bukan ciphertext')
            if cocok_plaintext(data, sidik_jari):
                alasan.append('mengandung plaintext')
            if alasan:
                temuan.append({'path': str(path), 'alasan': ', '.join(alasan)})
    return temuan


def scan_memori(pid, needles, chunk=8 * MiB):
    """Cari byte pattern pada seluruh region memori yang dapat dibaca.

    Mengembalikan dict {nama_needle: [region@offset, ...]}.
    """
    needles = {nama: data for nama, data in needles.items() if data}
    hasil = {nama: set() for nama in needles}
    if not needles:
        return {nama: [] for nama in needles}

    overlap = max(len(data) for data in needles.values()) - 1
    try:
        maps = open(f'/proc/{pid}/maps')
        mem = open(f'/proc/{pid}/mem', 'rb', buffering=0)
    except OSError as exc:
        raise RuntimeError(f'Gagal membuka memori proses {pid}: {exc}') from exc

    with maps, mem:
        for line in maps:
            bagian = line.split()
            if len(bagian) < 2 or 'r' not in bagian[1]:
                continue
            start, end = (int(x, 16) for x in bagian[0].split('-'))
            nama_region = bagian[-1] if len(bagian) >= 6 else '[anonim]'
            posisi = start
            ekor = b''
            while posisi < end:
                ukuran = min(chunk, end - posisi)
                try:
                    mem.seek(posisi)
                    data = mem.read(ukuran)
                except (OSError, ValueError):
                    break
                if not data:
                    break
                buf = ekor + data
                for nama, needle in needles.items():
                    if needle in buf:
                        hasil[nama].add(f'{nama_region}@{posisi:#x}')
                ekor = buf[-overlap:] if overlap else b''
                posisi += len(data)

    return {nama: sorted(lokasi) for nama, lokasi in hasil.items()}


def scan_berkas_untuk_bytes(direktori, needles, batas_mb=64):
    """Pindai berkas di direktori untuk mencari byte pattern (mis. KEK)."""
    needles = {nama: data for nama, data in needles.items() if data}
    hasil = {nama: [] for nama in needles}
    for direktori in direktori:
        root = Path(direktori)
        if not root.exists():
            continue
        for path in root.rglob('*'):
            if not path.is_file():
                continue
            try:
                if path.stat().st_size > batas_mb * MiB:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            for nama, needle in needles.items():
                if needle in data:
                    hasil[nama].append(str(path))
    return hasil
