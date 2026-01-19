# Cryptography Tool

A comprehensive Python GUI application for cryptographic operations including RSA, ECC, and hashing.

## Features

### RSA Operations
- **Key Generation**: Generate RSA keys with custom sizes (512-4096 bits)
- **Component Display**: View P, Q, N, E, D in hexadecimal format
- **Key Deduction**: Deduce key components from partial parameters (P,Q,E or N,E)
- **Format Conversion**: Convert between PEM and DER formats
- **Key Extraction**: Extract public key from private key
- **Encryption/Decryption**: Support for PKCS1v15 and OAEP schemes
- **Signing/Verification**: Support for PKCS1v15 and PSS schemes

### AES Operations (New)
- **Symmetric Key Generation**: Generate 128, 192, or 256-bit keys
- **Encryption/Decryption**: Secure AES-GCM (Galois/Counter Mode) authenticated encryption
- **Input/Output**: Support for Text, Hex, and File Input/Output
- **Key Loading**: Load binary or hex keys from files

### ECC Operations
- **Key Generation**: Generate ECC keys for multiple curves
  - NIST curves: P-256, P-384, P-521
  - Bitcoin curve: secp256k1
  - Edwards curve: Ed25519
- **Component Display**: View private key and public key coordinates in hex
- **Curve Parameters**: Display curve-specific parameters
- **Format Conversion**: Convert between PEM and DER formats
- **Signing/Verification**: ECDSA for NIST curves, EdDSA for Ed25519

### Hashing
- **Multiple Algorithms**: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, BLAKE2b, BLAKE2s
- **Flexible Input**: Text, hex, or file upload
- **Multiple Output Formats**: Hex or Base64

## Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Run the application:
```bash
python main.py
```

## Requirements

- Python 3.7+
- cryptography library
- pycryptodome library
- tkinter (usually included with Python)

## Usage

### RSA Keys Tab
1. Select key size and click "Generate RSA Key"
2. View all key components (P, Q, N, E, D) in hexadecimal
3. Export keys in PEM or DER format
4. Load existing keys and extract public keys
5. Deduce key components from partial parameters

### RSA Encrypt/Sign Tab
1. Load public key (for encryption) or private key (for decryption/signing)
2. Select algorithm (PKCS1v15, OAEP-SHA256, etc.)
3. Enter input data in ASCII or hex format
4. Encrypt/decrypt or sign/verify messages

### ECC Keys Tab
1. Select curve (P-256, Ed25519, etc.)
2. Generate key and view components
3. View curve parameters
4. Export keys in PEM or DER format
5. Load existing keys and extract public keys

### ECC Sign/Verify Tab
1. Load private key (for signing) or public key (for verification)
2. Select algorithm (ECDSA-SHA256 or EdDSA for Ed25519)
3. Enter message in ASCII or hex format
4. Sign messages or verify signatures

### Hashing Tab
1. Select hash algorithm
2. Enter input data or load from file
3. Compute hash
4. View result in hex or base64 format

## Security Notice

⚠️ **This tool is for educational and testing purposes only.**

- Do not use for production cryptographic operations without proper security review
- Be careful with private keys - never share them
- Some features (like N factorization) only work for small key sizes
- Always use appropriate key sizes and algorithms for your security requirements

## File Formats

### PEM Format
- Text-based format with Base64 encoding
- Starts with `-----BEGIN...-----`
- Human-readable and widely supported

### DER Format
- Binary format
- More compact than PEM
- Used in certificates and some protocols

## Tips

- **RSA Key Size**: Use at least 2048 bits for security (4096 recommended for long-term)
- **ECC Curves**: P-256 and Ed25519 are recommended for most applications
- **Hash Algorithms**: Avoid MD5 and SHA-1 for security-critical applications
- **Encryption Padding**: OAEP is more secure than PKCS1v15
- **Signature Schemes**: PSS is more secure than PKCS1v15 for RSA

## License & Disclaimer

This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later version.

### Disclaimer

This software is provided 'as is', without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose and noninfringement. In no event shall the authors or copyright holders be liable for any claim, damages or other liability, whether in an action of contract, tort or otherwise, arising from, out of or in connection with the software or the use or other dealings in the software.

**The author is not responsible for any damage or legal issues caused by the use of this software.** See `LICENSE` for the full GNU General Public License.
