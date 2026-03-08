import io
import os
import zipfile
import base64
import json
from typing import Tuple, Dict

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from PIL import Image


def derive_key(password: str, salt: bytes, iterations: int = 390000) -> bytes:
    pwd = password.encode("utf-8")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(pwd)


def encrypt_payload(payload: bytes, password: str) -> Tuple[bytes, bytes, bytes]:
    """Return (salt, nonce, ciphertext)"""
    salt = os.urandom(16)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, payload, None)
    return salt, nonce, ct


def decrypt_payload(salt: bytes, nonce: bytes, ct: bytes, password: str) -> bytes:
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None)


def compress_bytes(files: dict) -> bytes:
    """files: {filename: bytes} -> return zip archive bytes"""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, b in files.items():
            zf.writestr(name, b)
    return bio.getvalue()


def decompress_bytes(zip_bytes: bytes) -> dict:
    out = {}
    bio = io.BytesIO(zip_bytes)
    with zipfile.ZipFile(bio, mode="r") as zf:
        for info in zf.infolist():
            out[info.filename] = zf.read(info.filename)
    return out


def package_payload(files: dict, filename_hint: str = None) -> bytes:
    """Return payload bytes containing a small JSON header and zip body.
    Header JSON followed by a newline and the raw zip bytes. Header contains original filenames and sizes.
    """
    zipb = compress_bytes(files)
    header = {"files": [{"name": n, "size": len(b)} for n, b in files.items()]}
    if filename_hint:
        header["hint"] = filename_hint
    header_json = json.dumps(header).encode("utf-8")
    return len(header_json).to_bytes(4, "big") + header_json + zipb


def unpackage_payload(payload: bytes) -> Tuple[dict, Dict[str, bytes]]:
    if len(payload) < 4:
        raise ValueError("Payload too short")
    header_len = int.from_bytes(payload[:4], "big")
    header_json = payload[4:4 + header_len]
    header = json.loads(header_json.decode("utf-8"))
    zipb = payload[4 + header_len:]
    files = decompress_bytes(zipb)
    return header, files


def _bytes_to_bits(data: bytes) -> list:
    bits = []
    for b in data:
        for i in range(7, -1, -1):
            bits.append((b >> i) & 1)
    return bits


def _bits_to_bytes(bits: list) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        chunk = bits[i:i+8]
        for bit in chunk:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def embed_in_image(cover_path: str, payload_bytes: bytes, out_path: str) -> None:
    """Embed payload_bytes into an image using LSB on RGB channels.
    Format: 4-byte big-endian payload length followed by payload bytes.
    Raises ValueError if cover doesn't have enough capacity.
    """
    img = Image.open(cover_path)
    img = img.convert("RGBA") if "A" in img.getbands() else img.convert("RGB")
    w, h = img.size
    pixels = list(img.getdata())

    # Use only RGB channels for embedding (3 bits per pixel)
    capacity_bits = w * h * 3
    data = len(payload_bytes).to_bytes(4, "big") + payload_bytes
    bits = _bytes_to_bits(data)
    if len(bits) > capacity_bits:
        raise ValueError(f"Payload too large to embed in cover image (need {len(bits)} bits, capacity {capacity_bits} bits)")

    new_pixels = []
    bit_idx = 0
    for p in pixels:
        # p can be (r,g,b) or (r,g,b,a)
        r, g, b = p[0], p[1], p[2]
        r = (r & ~1) | (bits[bit_idx] if bit_idx < len(bits) else (r & 1))
        bit_idx += 1 if bit_idx < len(bits) else 0
        g = (g & ~1) | (bits[bit_idx] if bit_idx < len(bits) else (g & 1))
        bit_idx += 1 if bit_idx < len(bits) else 0
        b = (b & ~1) | (bits[bit_idx] if bit_idx < len(bits) else (b & 1))
        bit_idx += 1 if bit_idx < len(bits) else 0
        if len(p) == 4:
            new_pixels.append((r, g, b, p[3]))
        else:
            new_pixels.append((r, g, b))

    out_img = Image.new(img.mode, img.size)
    out_img.putdata(new_pixels)
    out_img.save(out_path)


def extract_from_image(stego_image_path: str) -> bytes:
    img = Image.open(stego_image_path)
    img = img.convert("RGBA") if "A" in img.getbands() else img.convert("RGB")
    pixels = list(img.getdata())

    bits = []
    for p in pixels:
        bits.append(p[0] & 1)
        bits.append(p[1] & 1)
        bits.append(p[2] & 1)

    # first 32 bits contain length
    if len(bits) < 32:
        raise ValueError("Not enough bits in image to contain payload length")
    header_bits = bits[:32]
    header_bytes = _bits_to_bytes(header_bits)
    payload_len = int.from_bytes(header_bytes, "big")
    total_bits_needed = 32 + payload_len * 8
    if len(bits) < total_bits_needed:
        raise ValueError("Image does not contain the full payload")
    payload_bits = bits[32:32 + payload_len * 8]
    return _bits_to_bytes(payload_bits)


PDF_MARKER_START = b"\n%%HIDDEN_PAYLOAD_START%%"
PDF_MARKER_END = b"%%HIDDEN_PAYLOAD_END%%"


def embed_in_pdf(cover_path: str, payload_bytes: bytes, out_path: str) -> None:
    """Embed payload by appending it to the PDF with markers.
    This is a simple technique: the payload is appended after the PDF EOF marker along with markers and length.
    Not perfectly stealthy, but avoids external native dependencies.
    """
    with open(cover_path, "rb") as f:
        pdf = f.read()
    if not pdf.startswith(b"%PDF"):
        raise ValueError("Cover file is not a PDF")
    length = len(payload_bytes).to_bytes(8, "big")
    out = pdf + PDF_MARKER_START + length + payload_bytes + PDF_MARKER_END
    with open(out_path, "wb") as f:
        f.write(out)


def extract_from_pdf(stego_pdf_path: str) -> bytes:
    with open(stego_pdf_path, "rb") as f:
        data = f.read()
    idx = data.find(PDF_MARKER_START)
    if idx == -1:
        raise ValueError("No hidden payload marker found in PDF")
    after = data[idx + len(PDF_MARKER_START):]
    if len(after) < 8:
        raise ValueError("Corrupted payload header in PDF")
    length = int.from_bytes(after[:8], "big")
    payload = after[8:8 + length]
    if len(payload) != length:
        raise ValueError("Incomplete payload in PDF")
    # optional check for end marker
    # end_idx = after.find(PDF_MARKER_END, 8 + length)
    return payload
