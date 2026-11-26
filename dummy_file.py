import os
import zipfile
from fpdf import FPDF
from docx import Document
from openpyxl import Workbook

def pad_zip_format(filename, generate_func, target_size_mb):
    """Membuat file DOCX/XLSX dasar dan membesarkan ukurannya tanpa merusak struktur"""
    # 1. Buat file dasar
    generate_func(filename)
    
    # 2. Hitung selisih ukuran yang dibutuhkan
    current_size = os.path.getsize(filename)
    target_size_bytes = int(target_size_mb * 1024 * 1024)
    padding_size = target_size_bytes - current_size
    
    # 3. Suntikkan file padding ke dalam struktur ZIP dokumen
    if padding_size > 0:
        with zipfile.ZipFile(filename, 'a', zipfile.ZIP_STORED) as zf:
            # Menggunakan karakter '0' sebagai beban ukuran
            zf.writestr('hidden_padding.txt', b'0' * padding_size)
    
    print(f"[+] {filename} berhasil dibuat dengan ukuran ~{target_size_mb} MB")

def make_excel_base(filename):
    wb = Workbook()
    ws = wb.active
    ws['A1'] = "Ini adalah file Excel Dummy"
    ws['A2'] = "Ukuran file ini telah dimodifikasi."
    wb.save(filename)

def make_docx_base(filename):
    doc = Document()
    doc.add_heading('File DOCX Dummy', 0)
    doc.add_paragraph('Dokumen ini dibuat menggunakan Python dengan ukuran yang dikustomisasi.')
    doc.save(filename)

def create_dummy_pdf(filename, target_size_mb):
    """Membuat PDF dan menambahkan padding bytes di akhir file"""
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, txt="Ini adalah file PDF Dummy", ln=1, align='C')
    pdf.output(filename)
    
    current_size = os.path.getsize(filename)
    target_size_bytes = int(target_size_mb * 1024 * 1024)
    padding_size = target_size_bytes - current_size
    
    if padding_size > 0:
        with open(filename, 'ab') as f:
            # Menambahkan komentar PDF setelah penanda akhir agar tidak merusak file
            f.write(b'\n% Padding: ' + b'0' * (padding_size - 12))
            
    print(f"[+] {filename} berhasil dibuat dengan ukuran ~{target_size_mb} MB")

def create_dummy_excel(filename, target_size_mb):
    pad_zip_format(filename, make_excel_base, target_size_mb)

def create_dummy_docx(filename, target_size_mb):
    pad_zip_format(filename, make_docx_base, target_size_mb)

if __name__ == "__main__":
    # Tentukan ukuran yang Anda inginkan (dalam Megabyte)
    UKURAN_MB = 1000 
    
    print("Mulai membuat file dummy...")
    
    create_dummy_pdf("1GB.pdf", UKURAN_MB)
    create_dummy_docx("1GB.docx", UKURAN_MB)
    create_dummy_excel("1GB.xlsx", UKURAN_MB)
    
    print("Selesai!")