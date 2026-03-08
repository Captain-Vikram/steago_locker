import tempfile
import os
import io
import math
import streamlit as st
from PIL import Image

import stego_core as sc


def estimate_image_capacity_bytes(image_path: str) -> int:
    img = Image.open(image_path)
    w, h = img.size
    # naive estimate: 1 LSB per channel per pixel => 3 bits per pixel
    bits = w * h * 3
    return bits // 8


def lock_flow(secret_file, cover_file, password: str, compress: bool):
    secret_name = secret_file.name
    secret_bytes = secret_file.read()

    files = {secret_name: secret_bytes}
    payload = sc.package_payload(files)
    if compress is False:
        # package_payload always compresses; for now keep it consistent.
        payload = sc.package_payload(files)

    salt, nonce, ct = sc.encrypt_payload(payload, password)
    enc_blob = salt + nonce + ct

    # save cover to temp file
    with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(cover_file.name)[1]) as tcover:
        tcover.write(cover_file.read())
        tcover_path = tcover.name

    ext = os.path.splitext(cover_file.name)[1].lower()

    # For images, estimate capacity; for PDFs we append so no image capacity check
    if ext != ".pdf":
        cap = estimate_image_capacity_bytes(tcover_path)
        if len(enc_blob) > cap:
            os.unlink(tcover_path)
            raise ValueError(f"Payload ({len(enc_blob)} bytes) likely exceeds cover capacity (~{cap} bytes). Choose a larger cover or compress/split payload.")

    # create output temp file
    with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(cover_file.name)[1]) as tout:
        tout_path = tout.name

    try:
        # choose embedding method by file extension
        if ext == ".pdf":
            sc.embed_in_pdf(tcover_path, enc_blob, tout_path)
        else:
            sc.embed_in_image(tcover_path, enc_blob, tout_path)
        with open(tout_path, "rb") as f:
            out_bytes = f.read()
    finally:
        try:
            os.unlink(tcover_path)
        except Exception:
            pass
        try:
            os.unlink(tout_path)
        except Exception:
            pass

    return out_bytes


def unlock_flow(locked_file, password: str):
    with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(locked_file.name)[1]) as tf:
        tf.write(locked_file.read())
        tf_path = tf.name

    try:
        # determine extraction method by extension
        if locked_file.name.lower().endswith('.pdf'):
            enc_blob = sc.extract_from_pdf(tf_path)
        else:
            enc_blob = sc.extract_from_image(tf_path)
    finally:
        try:
            os.unlink(tf_path)
        except Exception:
            pass

    if len(enc_blob) < 28:
        raise ValueError("Encrypted payload too short or corrupted")
    salt = enc_blob[:16]
    nonce = enc_blob[16:28]
    ct = enc_blob[28:]

    payload = sc.decrypt_payload(salt, nonce, ct, password)
    header, files = sc.unpackage_payload(payload)
    return header, files


def main():
    st.set_page_config(page_title="Stego File Locker", page_icon="🖼️")
    st.title("Steganography File Locker (Image covers)")

    st.markdown("""
    Lock (hide) a file inside a cover image, or unlock (extract) a hidden file from a cover. Files are first compressed and AES-256-GCM encrypted with a password-derived key, then embedded into the image using LSB steganography (Phase 1).
    """)

    mode = st.radio("Mode", ("Lock", "Unlock"))

    if mode == "Lock":
        secret = st.file_uploader("File to lock", type=None)
        cover = st.file_uploader("Cover file (PNG/JPG or PDF)", type=["png", "jpg", "jpeg", "pdf"]) 
        password = st.text_input("Password", type="password")
        compress = st.checkbox("Compress before encryption (recommended)", value=True)

        if st.button("Lock File"):
            if secret is None or cover is None:
                st.error("Please upload both the secret file and a cover image.")
            elif not password:
                st.error("Please enter a password.")
            else:
                try:
                    # Rewind uploaded files
                    secret.seek(0)
                    cover.seek(0)
                    out_bytes = lock_flow(secret, cover, password, compress)
                    # choose extension based on cover
                    if cover.name.lower().endswith(".pdf"):
                        out_name = f"locked_{os.path.splitext(cover.name)[0]}.pdf"
                    else:
                        out_name = f"locked_{os.path.splitext(cover.name)[0]}.png"
                    st.success("File locked — download below")
                    out_ext = os.path.splitext(cover.name)[1].lower()
                    if out_ext == ".pdf":
                        st.download_button("Download locked PDF", out_bytes, file_name=out_name, mime="application/pdf")
                    else:
                        st.download_button("Download locked image", out_bytes, file_name=out_name, mime="image/png")
                except Exception as e:
                    st.error(str(e))

    else:
        locked = st.file_uploader("Locked file (image or PDF)", type=["png", "jpg", "jpeg", "pdf"]) 
        password = st.text_input("Password", type="password", key="unlock_pwd")

        if st.button("Unlock File"):
            if locked is None:
                st.error("Please upload the locked image file.")
            elif not password:
                st.error("Please enter a password.")
            else:
                try:
                    locked.seek(0)
                    header, files = unlock_flow(locked, password)
                    st.success("Unlocked successfully — download recovered files below")
                    for name, b in files.items():
                        st.download_button(f"Download {name}", b, file_name=name, mime="application/octet-stream")
                except Exception as e:
                    st.error(str(e))


if __name__ == "__main__":
    main()
