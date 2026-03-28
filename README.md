# TrustVerify

**Prepared by:** Ghath Alhalabieh  
**Student ID:** 210208868

TrustVerify is a Python Command Line Interface (CLI) tool for checking file integrity and authenticity.
The project implements hashing, manifest generation, tamper detection, and RSA digital signatures as required by the mini-project specification.

## Features

- Generate a SHA-256 hash for any file
- Create a `metadata.json` manifest for a directory
- Detect modified, missing, and unexpected files
- Generate RSA public/private keys
- Sign `metadata.json` with the sender's private key
- Verify the signature with the sender's public key
- Optionally verify directory contents against the manifest

## Installation

```bash
pip install -r requirements.txt
```

## Commands

### 1) Hash a file

```bash
python trustverify.py hash example.txt
```

### 2) Generate a manifest

```bash
python trustverify.py manifest sender_folder -o metadata.json
```

### 3) Check directory integrity

```bash
python trustverify.py check sender_folder -m metadata.json
```

### 4) Generate RSA keys

```bash
python trustverify.py generate-keys --private-key private_key.pem --public-key public_key.pem
```

Optional password-protected private key:

```bash
python trustverify.py generate-keys --password mySecret123
```

### 5) Sign the manifest

```bash
python trustverify.py sign -m metadata.json --private-key private_key.pem -s metadata.sig
```

### 6) Verify the signature

```bash
python trustverify.py verify -m metadata.json -s metadata.sig --public-key public_key.pem
```

### 7) Verify signature + actual files

```bash
python trustverify.py verify -m metadata.json -s metadata.sig --public-key public_key.pem -d receiver_folder
```

## Suggested Video Demo Flow

1. Prepare a folder containing one or two files.
2. Generate the manifest.
3. Generate RSA keys.
4. Sign the manifest.
5. Verify the signature successfully.
6. Modify one file manually.
7. Run `check` or `verify -d ...` again.
8. Show that tampering is detected.

## Notes

- `metadata.json` stores file names, SHA-256 hashes, and file sizes.
- The signature is created over the SHA-256 digest of `metadata.json`.
- Hashing provides integrity, while digital signatures provide authenticity and support non-repudiation.
