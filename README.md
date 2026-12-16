# FileCrypt
A Python-based CLI tool implementing hybrid cryptography with AES-256-GCM, RSA-3072, password-based key derivation using scrypt, and authenticated chunked file processing.
# Secure File Encryption Tool

A Python command-line tool that protects sensitive files using **hybrid cryptography (AES-256-GCM + RSA-3072)**, with password-protected key storage and built-in integrity verification.

Built as a hands-on security project to practise applied cryptography: authenticated encryption, key management, password-based key derivation and tamper detection.

## Features

- **Hybrid encryption**: a random AES-256 key encrypts the file; that key is wrapped with RSA-OAEP (SHA-256). Fast for large files, and only the private-key holder can decrypt.
- **Password mode**: encrypt with just a password. The key is derived with **scrypt** (random 16-byte salt, N=2^15, r=8, p=1).
- **Authenticated encryption (AES-GCM)**: any modification of the file is detected, not just unreadable.
- **Streaming, chunked processing** (1 MiB chunks): large files do not need to fit in memory.
- **Secure key management**: RSA private key is stored encrypted (PKCS#8 + passphrase) and created with `0600` permissions.
- **Integrity verification**: `verify` authenticates a file without writing plaintext; `hash` computes/compares SHA-256.
- **Safe file handling**: output is written to a temp file and only moved into place after full verification; existing files are never overwritten without `--force`.

## Install

```bash
git clone <your-repo-url>
cd secure-file-encryption-tool
pip install -r requirements.txt
```

Requires Python 3.9+ and the [`cryptography`](https://cryptography.io) library.

## Usage

```bash
# 1. Generate an RSA keypair (private key is encrypted with your passphrase)
python -m sfet keygen --out-dir keys

# 2a. Encrypt with the public key (hybrid mode)
python -m sfet encrypt report.pdf --pubkey keys/sfet_public.pem

# 2b. ...or encrypt with a password
python -m sfet encrypt report.pdf

# 3. Verify the file is authentic and unmodified (no output written)
python -m sfet verify report.pdf.sfet --privkey keys/sfet_private.pem

# 4. Decrypt
python -m sfet decrypt report.pdf.sfet --privkey keys/sfet_private.pem -o report.pdf

# Hash utility
python -m sfet hash report.pdf
python -m sfet hash report.pdf --expect <sha256-hex>
```

For scripting, the password can be supplied through the `SFET_PASSWORD` environment variable (otherwise you are prompted securely).

Example session:

```
$ python -m sfet encrypt report.txt --pubkey keys/sfet_public.pem
encrypted -> report.txt.sfet
sha256(ciphertext) = 23479a1e...
$ python -m sfet verify report.txt.sfet --privkey keys/sfet_private.pem
OK: file is authentic and unmodified
```

## How it works

```
plaintext --split into 1 MiB chunks--> AES-256-GCM --> header || chunk1 || chunk2 || ...
                                           ^
          random 256-bit key  --RSA-OAEP--> wrapped key stored in header   (hybrid mode)
          scrypt(password, salt) -> key, salt stored in header               (password mode)
```

File format: `magic | version | mode | chunk size | nonce prefix | mode-specific key material | encrypted chunks`.

Each chunk is authenticated with the **header, chunk index and a final-chunk flag** as additional data. This means:

| Attack | Result |
|---|---|
| Flip any bit in data or header | Authentication fails |
| Reorder chunks | Fails (index is authenticated) |
| Truncate the file (drop the tail) | Fails (final-chunk flag missing) |
| Wrong password / wrong private key | Fails, and no output file is created |

Header fields are range-checked when reading, so a crafted file cannot force an excessive scrypt cost or oversized allocations.

## Tests

```bash
python -m unittest discover -s tests -v
```

14 tests cover round-trips (RSA and password mode, many file sizes including empty and chunk boundaries), wrong key/password, bit-flip tampering, header tampering, truncation, chunk reordering, overwrite protection, key-file permissions and a SHA-256 known-answer vector.

## Security notes and limitations

- Security depends on your password/passphrase strength and on keeping the private key safe. Lost key or passphrase means unrecoverable data.
- Metadata such as file size (roughly) and the encryption mode is visible; the original filename is not stored.
- This is an educational project built on the audited `cryptography` library. It has not had an independent security review, so do not treat it as a replacement for vetted tools such as age or GPG for high-stakes data.
- Not designed to defend against a compromised machine (malware, keyloggers, memory scraping).

## Project structure

```
sfet/
  crypto.py   file format, chunked AES-GCM, RSA-OAEP wrapping, scrypt, verification
  keys.py     RSA keypair generation and protected key storage
  cli.py      command-line interface
tests/        unit tests
```

## Skills demonstrated

Applied cryptography (AES-256-GCM, RSA-OAEP, scrypt, SHA-256), secure key management, authenticated encryption design, secure file handling, input validation, Python CLI development, unit testing.
