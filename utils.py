# utils.py
import math
from io import BytesIO
from PIL import Image
from docx import Document

# --- DOCX helpers ---
def read_docx(file_storage):
    # file_storage: Werkzeug FileStorage or path-like (works with file-like)
    doc = Document(file_storage)
    return "\n".join(p.text for p in doc.paragraphs)

def write_docx_bytes(text):
    doc = Document()
    for line in text.splitlines():
        doc.add_paragraph(line)
    buf = BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf

# --- TXT helpers ---
def read_txt(file_storage):
    raw = file_storage.read()
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="ignore")
    return str(raw)

def write_txt_bytes(text):
    return BytesIO(text.encode("utf-8"))

# --- bytes <-> PNG functions ---
def bytes_to_png_bytes(data_bytes):
    """
    Pack arbitrary bytes into a grayscale PNG and return BytesIO.
    Each byte -> one pixel (0..255). Pads with zeros to make square.
    """
    length = len(data_bytes)
    side = math.ceil(math.sqrt(length))
    total = side * side
    padding = total - length
    pixels = list(data_bytes) + [0] * padding
    img = Image.new("L", (side, side))
    img.putdata(pixels)
    buf = BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf

def png_bytes_to_bytes(file_storage):
    """
    Read PNG (FileStorage or file-like) and return raw bytes from pixels.
    Trailing zeros are not trimmed here — upper layers handle structure.
    """
    img = Image.open(file_storage).convert("L")
    data = bytes(img.getdata())
    # Trim trailing zeros that were added for padding is tricky; we keep all bytes
    return data.rstrip(b'\x00')  # attempt to remove padding zeros
