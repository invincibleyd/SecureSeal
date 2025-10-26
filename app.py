# app.py
import os
from flask import Flask, render_template, request, send_file, flash, redirect, url_for
from security import ensure_keys, sign_bytes, encrypt_bytes, decrypt_bytes, verify_signature, load_public_key
from utils import read_docx, read_txt, bytes_to_png_bytes, png_bytes_to_bytes, write_docx_bytes, write_txt_bytes

app = Flask(__name__)
app.secret_key = "dev-secret"  # change in prod
ensure_keys()

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "outputs")
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Helper to create output path
def save_buffer_to_path(buf, filename):
    path = os.path.join(OUTPUT_DIR, filename)
    with open(path, "wb") as f:
        f.write(buf.getbuffer())
    return path

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", result=None, verified=None, public_key_present=True)

# Encode & Sign route
@app.route("/encode", methods=["POST"])
def encode():
    file = request.files.get("file")
    if not file or file.filename == "":
        flash("Please upload a .txt or .docx file to encode.")
        return redirect(url_for("index"))
    name = file.filename
    ext = name.lower().rsplit(".",1)[-1]
    if ext == "txt":
        file.stream.seek(0)
        text = read_txt(file)
    elif ext == "docx":
        file.stream.seek(0)
        text = read_docx(file)
    else:
        flash("Unsupported file type. Use .txt or .docx")
        return redirect(url_for("index"))

    plaintext_bytes = text.encode("utf-8")
    signature_b64 = sign_bytes(plaintext_bytes)
    # payload = signature + separator + plaintext
    sep = b"::SIG::"
    payload = signature_b64.encode("ascii") + sep + plaintext_bytes
    encrypted = encrypt_bytes(payload)  # bytes
    # Pack encrypted bytes into PNG
    png_buf = bytes_to_png_bytes(encrypted)
    png_name = os.path.splitext(name)[0] + ".png"
    saved_path = save_buffer_to_path(png_buf, png_name)
    # Return the file as download
    return send_file(saved_path, as_attachment=True, download_name=png_name)

# Decode & Verify route
@app.route("/decode", methods=["POST"])
def decode():
    file = request.files.get("file")
    if not file or file.filename == "":
        flash("Please upload a PNG file to decode.")
        return redirect(url_for("index"))
    if not file.filename.lower().endswith(".png"):
        flash("Upload a .png file for decoding.")
        return redirect(url_for("index"))

    file.stream.seek(0)
    encrypted_bytes = png_bytes_to_bytes(file)
    try:
        decrypted = decrypt_bytes(encrypted_bytes)  # bytes: signature_b64::SIG::plaintext
    except Exception as e:
        flash("Decryption failed. The file may be corrupted or key mismatch.")
        return redirect(url_for("index"))

    try:
        sig_b64, _, plaintext = decrypted.partition(b"::SIG::")
        verified = verify_signature(sig_b64.decode('ascii'), plaintext)
    except Exception:
        verified = False
        plaintext = b""

    text = plaintext.decode("utf-8", errors="ignore")
    output_format = request.form.get("output", "txt")

    if output_format == "docx":
        buf = write_docx_bytes(text)
        filename = "decrypted.docx"
        buf_path = save_buffer_to_path(buf, filename)
        return send_file(buf_path, as_attachment=True, download_name=filename)
    else:
        # default: txt
        buf = write_txt_bytes(text)
        filename = "decrypted.txt"
        buf_path = save_buffer_to_path(buf, filename)
        # show verification result in UI by redirecting to index? we'll show direct download
        # But also display verification on page — we will redirect to show preview
        return send_file(buf_path, as_attachment=True, download_name=filename)

@app.route("/preview", methods=["POST"])
def preview():
    """
    Return decrypted preview and verification status in UI (without forcing download).
    """
    file = request.files.get("file")
    if not file or not file.filename.lower().endswith(".png"):
        flash("Upload a PNG to preview.")
        return redirect(url_for("index"))
    file.stream.seek(0)
    encrypted_bytes = png_bytes_to_bytes(file)
    try:
        decrypted = decrypt_bytes(encrypted_bytes)
    except Exception:
        flash("Decryption failed for preview.")
        return redirect(url_for("index"))
    try:
        sig_b64, _, plaintext = decrypted.partition(b"::SIG::")
        verified = verify_signature(sig_b64.decode('ascii'), plaintext)
    except Exception:
        verified = False
        plaintext = b""

    text = plaintext.decode("utf-8", errors="ignore")
    return render_template("index.html", result=text, verified=verified, public_key_present=True)

if __name__ == "__main__":
    app.run(debug=True)
