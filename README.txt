dari kode benchmark_enkripsi.py terdapat kode dummy file generator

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

yang dimana seharusnya mengambil hasil dari dummy.py
