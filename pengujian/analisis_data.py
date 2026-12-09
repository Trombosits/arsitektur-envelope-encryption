#!/usr/bin/env python3
"""Rancangan analisis data deskriptif (bagian 3.2.7 proposal).

Membaca raw.csv hasil benchmark, lalu menghasilkan:
  - tabel komparatif (mean, SD, CV, integritas, status)
  - grafik batang peak memory footprint
  - grafik garis latensi dan throughput
  - berkas ringkasan.md

Contoh:
  python3 pengujian/analisis_data.py hasil_pengujian/benchmark/20260101_120000
  python3 pengujian/analisis_data.py <direktori> --cv-threshold 5
"""

import argparse
import csv
import html
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import descriptive, size_label  # noqa: E402

WARNA = {
    'usulan': '#1f77b4',
    'konvensional': '#d62728',
}
NAMA_SKENARIO = {
    'usulan': 'Chunked-Streaming + Envelope',
    'konvensional': 'In-Memory Buffering',
}


def baca_csv(path):
    with open(path, newline='', encoding='utf-8') as handle:
        return list(csv.DictReader(handle))


def ke_angka(nilai):
    if nilai in (None, '', 'None'):
        return None
    try:
        return float(nilai)
    except ValueError:
        return None


def kelompokkan(baris):
    grup = {}
    for row in baris:
        kunci = (row['skenario'], int(row['ukuran_mb']))
        grup.setdefault(kunci, []).append(row)
    return grup


def ringkas(grup, ambang_cv):
    hasil = []
    for (skenario, ukuran), daftar in sorted(grup.items(), key=lambda item: (item[0][1], item[0][0])):
        valid = [row for row in daftar if row['status'] == 'ok']
        latensi = descriptive([ke_angka(row['latensi_total_s']) for row in valid])
        enkripsi = descriptive([ke_angka(row['latensi_enkripsi_s']) for row in valid])
        dekripsi = descriptive([ke_angka(row['latensi_dekripsi_s']) for row in valid])
        memori = descriptive([ke_angka(row['peak_memori_mb']) for row in valid])
        throughput = descriptive([ke_angka(row['throughput_mbps']) for row in valid])
        throughput_enkripsi = descriptive(
            [ke_angka(row.get('throughput_enkripsi_mbps')) for row in valid]
        )
        throughput_dekripsi = descriptive(
            [ke_angka(row.get('throughput_dekripsi_mbps')) for row in valid]
        )
        residu_iterasi = sum(1 for row in valid if ke_angka(row.get('residu_plaintext')) or 0)
        integritas_lulus = sum(1 for row in valid if row['integritas'] == 'True')
        flag = []
        if len(valid) < len(daftar):
            flag.append(f'{len(daftar) - len(valid)} gagal')
        if any(
            nilai is not None and nilai > ambang_cv
            for nilai in (latensi['cv_pct'], memori['cv_pct'])
        ):
            flag.append(f'CV>{ambang_cv:g}%')
        if integritas_lulus != len(valid):
            flag.append('integritas gagal')
        if residu_iterasi:
            flag.append(f'residu {residu_iterasi}')
        hasil.append({
            'skenario': skenario,
            'ukuran_mb': ukuran,
            'n': len(valid),
            'latensi': latensi,
            'enkripsi': enkripsi,
            'dekripsi': dekripsi,
            'memori': memori,
            'throughput': throughput,
            'throughput_enkripsi': throughput_enkripsi,
            'throughput_dekripsi': throughput_dekripsi,
            'residu_iterasi': residu_iterasi,
            'integritas': f'{integritas_lulus}/{len(valid)}',
            'flag': ', '.join(flag) or 'OK',
        })
    return hasil


# ==========================================
# KORELASI PEARSON
# ==========================================
def _t_dua_sisi(r, n):
    """p-value dua sisi untuk r memakai aproksimasi distribusi-t (tanpa scipy)."""
    if n < 3 or r is None:
        return None
    if abs(r) >= 1.0:
        return 0.0
    t = abs(r) * math.sqrt((n - 2) / (1 - r * r))
    df = n - 2

    def densitas(x):
        return (
            math.gamma((df + 1) / 2)
            / (math.sqrt(df * math.pi) * math.gamma(df / 2))
            * (1 + x * x / df) ** (-(df + 1) / 2)
        )

    batas = max(200.0, t * 20)
    langkah = (batas - t) / 2000
    total = densitas(t) + densitas(batas)
    for i in range(1, 2000):
        total += (4 if i % 2 else 2) * densitas(t + i * langkah)
    ekor = total * langkah / 3
    return max(0.0, min(1.0, 2 * ekor))


def pearson(x, y):
    """Koefisien korelasi Pearson + r^2, n, dan p-value dua sisi."""
    pasangan = [
        (float(a), float(b))
        for a, b in zip(x, y)
        if a is not None and b is not None
    ]
    n = len(pasangan)
    if n < 2:
        return {'r': None, 'r2': None, 'n': n, 'p': None,
                'catatan': 'data tidak cukup'}
    xs = [p[0] for p in pasangan]
    ys = [p[1] for p in pasangan]
    rata_x = sum(xs) / n
    rata_y = sum(ys) / n
    pembilang = sum((a - rata_x) * (b - rata_y) for a, b in pasangan)
    penyebut_x = math.sqrt(sum((a - rata_x) ** 2 for a in xs))
    penyebut_y = math.sqrt(sum((b - rata_y) ** 2 for b in ys))
    if penyebut_x == 0 or penyebut_y == 0:
        konstan = []
        if penyebut_y == 0:
            konstan.append('Y')
        if penyebut_x == 0:
            konstan.append('X')
        return {'r': None, 'r2': None, 'n': n, 'p': None,
                'catatan': f'{" & ".join(konstan)} konstan (varians 0)'}
    r = pembilang / (penyebut_x * penyebut_y)
    return {'r': r, 'r2': r * r, 'n': n, 'p': _t_dua_sisi(r, n), 'catatan': ''}


def hitung_korelasi(groups):
    """Korelasi X1 (ukuran berkas) terhadap Y1/Y2/Y3 per skenario.

    Memakai nilai mean per ukuran (bukan tiap iterasi) agar tidak terjadi
    pseudo-replikasi: n = jumlah ukuran berkas.
    """
    definisi = [
        ('peak_memori', 'Peak Memory Footprint (MB)'),
        ('latensi_enkripsi', 'Latensi Enkripsi (detik)'),
        ('latensi_dekripsi', 'Latensi Dekripsi (detik)'),
        ('latensi_total', 'Latensi Total (detik)'),
        ('throughput_enkripsi', 'Throughput Enkripsi (MB/s)'),
        ('throughput_dekripsi', 'Throughput Dekripsi (MB/s)'),
    ]
    hasil = []
    for skenario in ('usulan', 'konvensional'):
        milik = sorted(
            [g for g in groups if g['skenario'] == skenario],
            key=lambda g: g['ukuran_mb'],
        )
        if len(milik) < 2:
            continue
        ukuran = [g['ukuran_mb'] for g in milik]
        nilai = {
            'peak_memori': [g['memori']['mean'] for g in milik],
            'latensi_enkripsi': [g['enkripsi']['mean'] for g in milik],
            'latensi_dekripsi': [g['dekripsi']['mean'] for g in milik],
            'latensi_total': [g['latensi']['mean'] for g in milik],
            'throughput_enkripsi': [g['throughput_enkripsi']['mean'] for g in milik],
            'throughput_dekripsi': [g['throughput_dekripsi']['mean'] for g in milik],
        }
        for kunci, label in definisi:
            stat = pearson(ukuran, nilai[kunci])
            hasil.append({'skenario': skenario, 'metrik': label, **stat})
    return hasil


# ==========================================
# GRAFIK SVG (tanpa dependensi eksternal)
# ==========================================
def _skala_y(nilai_maks):
    """Kembalikan (batas_atas, langkah) agar 5 langkah selalu menutup nilai maksimum."""
    if not nilai_maks or nilai_maks <= 0:
        return 1.0, 0.2
    kasar = nilai_maks / 5
    magnitudo = 10 ** math.floor(math.log10(kasar))
    for faktor in (1, 2, 2.5, 5, 10):
        langkah = magnitudo * faktor
        if langkah >= kasar:
            return langkah * 5, langkah
    return kasar * 5, kasar


def _format_tick(nilai, langkah):
    if langkah >= 10:
        return f'{nilai:.0f}'
    if langkah >= 1:
        return f'{nilai:.1f}'
    return f'{nilai:.2f}' if langkah >= 0.1 else f'{nilai:.3f}'


def _sumbu(x0, y0, lebar, tinggi, nilai_maks, satuan, label_x, label_y):
    bagian = []
    batas, langkah = _skala_y(nilai_maks)
    for i in range(6):
        nilai = langkah * i
        y = y0 + tinggi - (nilai / batas) * tinggi
        bagian.append(
            f'<line x1="{x0}" y1="{y:.1f}" x2="{x0 + lebar}" y2="{y:.1f}" '
            f'stroke="#e4e7eb" stroke-width="1"/>'
            f'<text x="{x0 - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-size="11" fill="#5b6470">{_format_tick(nilai, langkah)}</text>'
        )
    bagian.append(
        f'<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0 + tinggi}" stroke="#9aa3ad"/>'
        f'<line x1="{x0}" y1="{y0 + tinggi}" x2="{x0 + lebar}" y2="{y0 + tinggi}" stroke="#9aa3ad"/>'
        f'<text x="{x0 + lebar / 2}" y="{y0 + tinggi + 34}" text-anchor="middle" '
        f'font-size="12" fill="#39424e">{html.escape(label_x)}</text>'
        f'<text x="14" y="{y0 + tinggi / 2}" text-anchor="middle" font-size="12" '
        f'fill="#39424e" transform="rotate(-90 14 {y0 + tinggi / 2})">{html.escape(label_y)} ({satuan})</text>'
    )
    return bagian


def _legenda(series, x, y):
    bagian = []
    for i, item in enumerate(series):
        posisi = y + i * 18
        bagian.append(
            f'<rect x="{x}" y="{posisi - 9}" width="12" height="12" fill="{item["warna"]}" rx="2"/>'
            f'<text x="{x + 18}" y="{posisi + 1}" font-size="12" fill="#39424e">'
            f'{html.escape(item["nama"])}</text>'
        )
    return bagian


def svg_batang(judul, labels, series, satuan, label_y):
    lebar, tinggi = 820, 380
    kiri, atas, kanan, bawah = 70, 30, 30, 70
    area_l, area_t = lebar - kiri - kanan, tinggi - atas - bawah
    nilai_maks = max(
        [v for item in series for v in item['values'] if v is not None] or [0]
    )
    batas, _ = _skala_y(nilai_maks)
    bagian = [
        f'<figure><figcaption>{html.escape(judul)}</figcaption>',
        f'<svg viewBox="0 0 {lebar} {tinggi}" role="img" aria-label="{html.escape(judul)}">',
    ]
    bagian += _sumbu(kiri, atas, area_l, area_t, nilai_maks, satuan, 'Ukuran berkas', label_y)
    langkah = area_l / max(len(labels), 1)
    lebar_grup = langkah * 0.7
    lebar_batang = lebar_grup / max(len(series), 1)
    for i, label in enumerate(labels):
        pusat = kiri + langkah * i + langkah / 2
        bagian.append(
            f'<text x="{pusat:.1f}" y="{atas + area_t + 18}" text-anchor="middle" '
            f'font-size="11" fill="#5b6470">{html.escape(label)}</text>'
        )
        for j, item in enumerate(series):
            nilai = item['values'][i]
            if nilai is None:
                continue
            tinggi_batang = (nilai / batas) * area_t
            x = pusat - lebar_grup / 2 + j * lebar_batang
            bagian.append(
                f'<rect x="{x:.1f}" y="{atas + area_t - tinggi_batang:.1f}" '
                f'width="{lebar_batang - 2:.1f}" height="{tinggi_batang:.1f}" '
                f'fill="{item["warna"]}" rx="2"><title>{html.escape(item["nama"])} '
                f'{label}: {nilai:.2f} {satuan}</title></rect>'
            )
    bagian += _legenda(series, lebar - kanan - 220, atas + 10)
    bagian.append('</svg></figure>')
    return '\n'.join(bagian)


def svg_garis(judul, labels, series, satuan, label_y):
    lebar, tinggi = 820, 380
    kiri, atas, kanan, bawah = 70, 30, 30, 70
    area_l, area_t = lebar - kiri - kanan, tinggi - atas - bawah
    nilai_maks = max(
        [v for item in series for v in item['values'] if v is not None] or [0]
    )
    batas, _ = _skala_y(nilai_maks)
    bagian = [
        f'<figure><figcaption>{html.escape(judul)}</figcaption>',
        f'<svg viewBox="0 0 {lebar} {tinggi}" role="img" aria-label="{html.escape(judul)}">',
    ]
    bagian += _sumbu(kiri, atas, area_l, area_t, nilai_maks, satuan, 'Ukuran berkas', label_y)
    langkah = area_l / max(len(labels), 1)
    for i, label in enumerate(labels):
        pusat = kiri + langkah * i + langkah / 2
        bagian.append(
            f'<text x="{pusat:.1f}" y="{atas + area_t + 18}" text-anchor="middle" '
            f'font-size="11" fill="#5b6470">{html.escape(label)}</text>'
        )
    for item in series:
        titik = []
        for i, nilai in enumerate(item['values']):
            if nilai is None:
                titik.append(None)
                continue
            x = kiri + langkah * i + langkah / 2
            y = atas + area_t - (nilai / batas) * area_t
            titik.append((x, y))
        jalur = [(x, y) for x, y in (t for t in titik if t)]
        if len(jalur) > 1:
            bagian.append(
                f'<polyline points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in jalur)}" '
                f'fill="none" stroke="{item["warna"]}" stroke-width="2.5"/>'
            )
        for i, t in enumerate(titik):
            if not t:
                continue
            nilai = item['values'][i]
            bagian.append(
                f'<circle cx="{t[0]:.1f}" cy="{t[1]:.1f}" r="4" fill="{item["warna"]}">'
                f'<title>{html.escape(item["nama"])} {labels[i]}: {nilai:.2f} {satuan}</title></circle>'
            )
    bagian += _legenda(series, lebar - kanan - 220, atas + 10)
    bagian.append('</svg></figure>')
    return '\n'.join(bagian)


# ==========================================
# LAPORAN
# ==========================================
def fmt(nilai, digit=2):
    return '-' if nilai is None else f'{nilai:.{digit}f}'


def buat_tabel(groups):
    baris = []
    for group in groups:
        memori = group['memori']
        latensi = group['latensi']
        enkripsi = group['enkripsi']
        dekripsi = group['dekripsi']
        throughput_enkripsi = group['throughput_enkripsi']
        throughput_dekripsi = group['throughput_dekripsi']
        warna = 'class="gagal"' if group['flag'] != 'OK' else ''
        baris.append(
            f'<tr {warna}><td>{html.escape(NAMA_SKENARIO.get(group["skenario"], group["skenario"]))}</td>'
            f'<td>{size_label(group["ukuran_mb"])}</td><td>{group["n"]}</td>'
            f'<td>{fmt(enkripsi["mean"], 3)} &plusmn; {fmt(enkripsi["sd"], 3)}</td>'
            f'<td>{fmt(dekripsi["mean"], 3)} &plusmn; {fmt(dekripsi["sd"], 3)}</td>'
            f'<td>{fmt(latensi["mean"], 3)} &plusmn; {fmt(latensi["sd"], 3)}</td>'
            f'<td>{fmt(latensi["cv_pct"], 2)}</td>'
            f'<td>{fmt(memori["mean"], 1)} &plusmn; {fmt(memori["sd"], 2)}</td>'
            f'<td>{fmt(memori["cv_pct"], 2)}</td>'
            f'<td>{fmt(throughput_enkripsi["mean"], 1)}</td>'
            f'<td>{fmt(throughput_dekripsi["mean"], 1)}</td>'
            f'<td>{group["integritas"]}</td><td>{group["residu_iterasi"]}</td>'
            f'<td>{html.escape(group["flag"])}</td></tr>'
        )
    return (
        '<table><thead><tr><th>Skenario</th><th>Ukuran</th><th>n</th>'
        '<th>Latensi enkripsi (s)<br>mean &plusmn; SD</th>'
        '<th>Latensi dekripsi (s)<br>mean &plusmn; SD</th>'
        '<th>Latensi total (s)<br>mean &plusmn; SD</th><th>CV latensi (%)</th>'
        '<th>Peak memori (MB)<br>mean &plusmn; SD</th><th>CV memori (%)</th>'
        '<th>Throughput enkripsi (MB/s)</th><th>Throughput dekripsi (MB/s)</th>'
        '<th>Integritas</th><th>Residu</th><th>Status</th>'
        '</tr></thead><tbody>' + ''.join(baris) + '</tbody></table>'
    )


def buat_tabel_korelasi(korelasi):
    baris = []
    for item in korelasi:
        r = item['r']
        p = item['p']
        awal, akhir = ('<tr class="gagal">', '</tr>') if item.get('catatan') else ('<tr>', '</tr>')
        baris.append(
            f'{awal}<td>{html.escape(NAMA_SKENARIO.get(item["skenario"], item["skenario"]))}</td>'
            f'<td>{html.escape(item["metrik"])}</td>'
            f'<td>{fmt(r, 4)}</td>'
            f'<td>{fmt(item["r2"], 4)}</td>'
            f'<td>{fmt(p, 4)}</td>'
            f'<td>{item["n"]}</td>'
            f'<td>{html.escape(item.get("catatan", "")) or "&mdash;"}</td>{akhir}'
        )
    return (
        '<table><thead><tr><th>Skenario</th><th>Metrik (Y)</th>'
        '<th>r (X1: ukuran)</th><th>r&sup2;</th><th>p-value</th><th>n (ukuran)</th><th>Catatan</th>'
        '</tr></thead><tbody>' + ''.join(baris) + '</tbody></table>'
    )


def buat_laporan(groups, metadata, output_dir, ambang_cv, korelasi=None):
    labels = sorted({group['ukuran_mb'] for group in groups})
    label_teks = [size_label(ukuran) for ukuran in labels]

    def deret(kunci, sub):
        hasil = {}
        for skenario in ('usulan', 'konvensional'):
            nilai = []
            for ukuran in labels:
                cocok = [g for g in groups if g['skenario'] == skenario and g['ukuran_mb'] == ukuran]
                nilai.append(cocok[0][kunci][sub] if cocok and cocok[0][kunci][sub] is not None else None)
            hasil[skenario] = nilai
        return [
            {'nama': NAMA_SKENARIO.get(s, s), 'warna': WARNA.get(s, '#555'), 'values': v}
            for s, v in hasil.items()
        ]

    grafik = '\n'.join([
        svg_batang('Peak Memory Footprint', label_teks, deret('memori', 'mean'), 'MB',
                   'Peak memori'),
        svg_garis('Latensi Enkripsi', label_teks, deret('enkripsi', 'mean'), 'detik',
                  'Latensi enkripsi'),
        svg_garis('Latensi Dekripsi', label_teks, deret('dekripsi', 'mean'), 'detik',
                  'Latensi dekripsi'),
        svg_garis('Latensi Pemrosesan Total', label_teks, deret('latensi', 'mean'), 'detik',
                  'Latensi total'),
        svg_garis('Throughput Enkripsi', label_teks, deret('throughput_enkripsi', 'mean'),
                  'MB/s', 'Throughput enkripsi'),
        svg_garis('Throughput Dekripsi', label_teks, deret('throughput_dekripsi', 'mean'),
                  'MB/s', 'Throughput dekripsi'),
    ])

    korelasi_html = (
        f'<h2>Korelasi Pearson (X1 &rarr; Y)</h2>'
        f'{buat_tabel_korelasi(korelasi or [])}'
        if korelasi else ''
    )

    meta_rows = ''.join(
        f'<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>'
        for k, v in metadata.items()
        if not isinstance(v, (dict, list))
    )

    dokumen = f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Laporan Benchmark Arsitektur Enkripsi</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ font-family: -apple-system, "Segoe UI", Roboto, sans-serif; margin: 0;
         padding: 32px; color: #1f2933; background: #f7f9fb; }}
  main {{ max-width: 1000px; margin: 0 auto; background: #fff; padding: 32px 36px;
          border-radius: 12px; box-shadow: 0 1px 3px rgba(16,24,40,.08); }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }}
  h2 {{ font-size: 17px; margin: 32px 0 12px; }}
  p.sub {{ color: #616b76; margin: 0 0 24px; font-size: 14px; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ border: 1px solid #e1e6eb; padding: 7px 9px; text-align: left; }}
  th {{ background: #f2f5f8; font-weight: 600; }}
  tr.gagal td {{ background: #fff5f5; }}
  figure {{ margin: 0 0 28px; }}
  figcaption {{ font-weight: 600; font-size: 14px; margin-bottom: 6px; }}
  svg {{ width: 100%; height: auto; background: #fff; }}
  .catatan {{ font-size: 12.5px; color: #616b76; line-height: 1.6; }}
</style>
</head>
<body>
<main>
  <h1>Laporan Benchmark Arsitektur Enkripsi</h1>
  <p class="sub">Chunked-Streaming + Envelope Encryption vs In-Memory Buffering</p>
  <table>{meta_rows}</table>
  <h2>Tabel Komparatif</h2>
  {buat_tabel(groups)}
  {korelasi_html}
  <h2>Grafik</h2>
  {grafik}
  <h2>Catatan</h2>
  <p class="catatan">
    Ambang koefisien variasi (CV) yang digunakan: {ambang_cv:g}% sesuai rancangan reliabilitas.
    Baris berwarna merah menandakan ada iterasi gagal, CV melebihi ambang, integritas SHA-256
    tidak terpenuhi, atau ditemukan residu plaintext. Skenario <em>konvensional</em> yang gagal
    dengan status OOM menandakan batas kegagalan in-memory buffering pada ukuran berkas tersebut.
    Korelasi Pearson dihitung antara ukuran berkas (X1) dan nilai rata-rata tiap metrik (Y),
    sehingga n = jumlah ukuran berkas yang diuji.
  </p>
</main>
</body>
</html>
"""
    (output_dir / 'laporan.html').write_text(dokumen, encoding='utf-8')


def buat_markdown(groups, metadata, ambang_cv, korelasi=None):
    baris = [
        '# Laporan Benchmark Arsitektur Enkripsi',
        '',
        f"- Waktu: {metadata.get('mulai', '-')}",
        f"- Ukuran: {', '.join(size_label(u) for u in metadata.get('ukuran_mb', []))}",
        f"- Iterasi: {metadata.get('iterasi', '-')} (+ {metadata.get('warmup', 0)} warm-up)",
        f"- Ambang CV: {ambang_cv:g}%",
        '',
        '## Tabel Komparatif',
        '',
        '| Skenario | Ukuran | n | Latensi enc (s) | Latensi dec (s) | Latensi total (s) | CV% '
        '| Peak (MB) | CV% | Thpt enc (MB/s) | Thpt dec (MB/s) | Integritas | Residu | Status |',
        '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|',
    ]
    for group in groups:
        baris.append(
            f"| {NAMA_SKENARIO.get(group['skenario'], group['skenario'])} "
            f"| {size_label(group['ukuran_mb'])} | {group['n']} "
            f"| {fmt(group['enkripsi']['mean'], 3)} | {fmt(group['dekripsi']['mean'], 3)} "
            f"| {fmt(group['latensi']['mean'], 3)} | {fmt(group['latensi']['cv_pct'], 2)} "
            f"| {fmt(group['memori']['mean'], 1)} | {fmt(group['memori']['cv_pct'], 2)} "
            f"| {fmt(group['throughput_enkripsi']['mean'], 1)} "
            f"| {fmt(group['throughput_dekripsi']['mean'], 1)} "
            f"| {group['integritas']} | {group['residu_iterasi']} | {group['flag']} |"
        )
    if korelasi:
        baris += [
            '',
            '## Korelasi Pearson (X1 ukuran berkas -> Y)',
            '',
            '| Skenario | Metrik | r | r^2 | p-value | n | Catatan |',
            '|---|---|---|---|---|---|---|',
        ]
        for item in korelasi:
            baris.append(
                f"| {NAMA_SKENARIO.get(item['skenario'], item['skenario'])} "
                f"| {item['metrik']} | {fmt(item['r'], 4)} | {fmt(item['r2'], 4)} "
                f"| {fmt(item['p'], 4)} | {item['n']} | {item.get('catatan', '') or '-'} |"
            )
    return '\n'.join(baris) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description='Analisis deskriptif hasil benchmark.')
    parser.add_argument('direktori', help='Direktori hasil benchmark (berisi raw.csv)')
    parser.add_argument('--cv-threshold', type=float, default=5.0,
                        help='Ambang CV dalam persen (default: 5)')
    args = parser.parse_args(argv)

    direktori = Path(args.direktori).resolve()
    raw_path = direktori / 'raw.csv'
    if not raw_path.is_file():
        raise SystemExit(
            f'raw.csv tidak ditemukan di {direktori}.\n'
            'raw.csv ditulis setelah minimal satu iterasi benchmark selesai. '
            'Jika benchmark dibatalkan sebelum iterasi pertama kelar, belum ada data. '
            'Jalankan ulang benchmark (raw.csv parsial tetap disimpan selama berjalan), '
            'atau arahkan ke direktori run lain.'
        )

    baris = baca_csv(raw_path)
    groups = ringkas(kelompokkan(baris), args.cv_threshold)
    korelasi = hitung_korelasi(groups)

    meta_path = direktori / 'meta.json'
    metadata = json.loads(meta_path.read_text(encoding='utf-8')) if meta_path.is_file() else {}

    buat_laporan(groups, metadata, direktori, args.cv_threshold, korelasi)
    (direktori / 'ringkasan.md').write_text(
        buat_markdown(groups, metadata, args.cv_threshold, korelasi), encoding='utf-8'
    )
    (direktori / 'korelasi.json').write_text(
        json.dumps(korelasi, indent=2, ensure_ascii=False), encoding='utf-8'
    )

    print(f'{len(baris)} baris mentah, {len(groups)} grup')
    print(f'Laporan HTML: {direktori / "laporan.html"}')
    print(f'Ringkasan MD: {direktori / "ringkasan.md"}')
    print(f'Korelasi JSON: {direktori / "korelasi.json"}')
    for item in korelasi:
        catatan = f" [{item['catatan']}]" if item.get('catatan') else ''
        print(
            f"  r({item['skenario']}, {item['metrik']}) = {fmt(item['r'], 4)} "
            f"(r2={fmt(item['r2'], 4)}, p={fmt(item['p'], 4)}, n={item['n']}){catatan}"
        )
    gagal = [g for g in groups if g['flag'] != 'OK']
    if gagal:
        print(f'{len(gagal)} grup memiliki flag (lihat tabel).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
