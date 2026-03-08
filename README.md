# File Security & Steganography Suite

A comprehensive toolkit for file encryption, steganography, and steganography detection.

## Features

### 1. AES File Encryptor (`main.py`)

- Simple file encryption/decryption using AES-256-GCM
- Password-based key derivation (PBKDF2-HMAC-SHA256)
- Direct file-to-file encryption

### 2. Steganography File Locker (`stego_app.py`)

- Hide files inside cover images (PNG/JPG) using LSB steganography
- Hide files inside cover PDFs using append method
- AES-256-GCM encryption before hiding
- File compression to reduce payload size

### 3. Steganography Detector (`detector_app.py`)

- Detect hidden data in images, PDFs, audio, and text files
- LSB pattern analysis and entropy calculations
- Recognition of common steganography formats
- Confidence scoring and detailed analysis reports

## How to run

1. Install requirements:

   ```bash
   pip install -r requirements.txt
   ```

2. Choose your app:

   ```bash
   # Basic file encryption
   streamlit run main.py

   # Steganography (hide/extract files)
   streamlit run stego_app.py

   # Steganography detection
   streamlit run detector_app.py
   ```

## Detection Capabilities

The steganography detector can identify:

**Images:**

- LSB steganography patterns
- Unusual entropy in pixel data
- Custom format recognition
- Common tool signatures

**PDFs:**

- Appended data after EOF
- Suspicious trailing content
- Hidden streams and objects

**Audio (WAV):**

- LSB patterns in audio samples
- Entropy analysis of sample data

**Text:**

- Whitespace steganography
- Unusual Unicode patterns

## Security Notes

- Use strong passwords for all encryption operations
- Steganography provides secrecy through obscurity, not cryptographic security
- The detector may have false positives on highly compressed or noisy files
- For production use, implement additional security hardening
