"""Core file format and streaming authenticated encryption.

File layout (all integers big-endian):

    magic        4 bytes   b"SFET"
    version      1 byte    1
    mode         1 byte    1 = RSA hybrid, 2 = password
    chunk_size   4 bytes   plaintext bytes per chunk
    nonce_prefix 4 bytes   random per file
    -- mode 1 --  wrapped_len (2) | RSA-OAEP(SHA-256) wrapped AES-256 key
    -- mode 2 --  salt (16) | scrypt log2(N) (1) | r (1) | p (1)
    chunks...    each = AES-256-GCM(ciphertext || 16-byte tag)

Every chunk is authenticated with AAD = header || chunk_index || final_flag.
That binds the chunks to the header, to their position (no reordering) and
marks the last chunk (no silent truncation). Plaintext is only released after
the whole file has authenticated successfully.
"""

import hashlib
import os
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SFET"
VERSION = 1
MODE_RSA = 1
MODE_PASSWORD = 2

TAG_LEN = 16
KEY_LEN = 32
DEFAULT_CHUNK = 1024 * 1024  # 1 MiB
MAX_CHUNK = 64 * 1024 * 1024

# scrypt cost: N = 2**15, r = 8, p = 1 (~32 MiB, a common interactive default)
SCRYPT_LOG2_N, SCRYPT_R, SCRYPT_P = 15, 8, 1
# Bounds enforced when *reading* a header so a crafted file cannot force huge KDF cost.
SCRYPT_MAX_LOG2_N, SCRYPT_MAX_R, SCRYPT_MAX_P = 20, 8, 4
SCRYPT_MIN_LOG2_N = 14

_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class DecryptionError(Exception):
    """Wrong key/password, corrupted data, or tampered file."""


class FormatError(Exception):
    """Not a valid SFET file."""


# ---------------------------------------------------------------- helpers

def _derive_key(password, salt, log2_n, r, p):
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=2**log2_n, r=r, p=p)
    return kdf.derive(password.encode())


def _nonce(prefix, index):
    return prefix + struct.pack(">Q", index)


def _aad(header, index, final):
    return header + struct.pack(">QB", index, 1 if final else 0)


def _read_exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise FormatError("file is truncated or not an SFET file")
    return data


def _atomic_output(dest, overwrite):
    """Open a temp file next to `dest`; caller renames it on success."""
    dest = Path(dest)
    if dest.exists() and not overwrite:
        raise FileExistsError(f"{dest} already exists (use --force)")
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".sfet-", suffix=".tmp")
    os.chmod(tmp, 0o600)
    return os.fdopen(fd, "wb"), Path(tmp), dest


# ---------------------------------------------------------------- encrypt

def encrypt_file(src, dest, *, public_key=None, password=None,
                 chunk_size=DEFAULT_CHUNK, overwrite=False):
    """Encrypt `src` to `dest` using either an RSA public key (hybrid) or a password."""
    if (public_key is None) == (password is None):
        raise ValueError("provide exactly one of public_key or password")
    if not 0 < chunk_size <= MAX_CHUNK:
        raise ValueError("invalid chunk size")

    nonce_prefix = os.urandom(4)
    if public_key is not None:
        mode = MODE_RSA
        data_key = AESGCM.generate_key(bit_length=256)
        wrapped = public_key.encrypt(data_key, _OAEP)
        mode_part = struct.pack(">H", len(wrapped)) + wrapped
    else:
        mode = MODE_PASSWORD
        salt = os.urandom(16)
        data_key = _derive_key(password, salt, SCRYPT_LOG2_N, SCRYPT_R, SCRYPT_P)
        mode_part = salt + struct.pack(">BBB", SCRYPT_LOG2_N, SCRYPT_R, SCRYPT_P)

    header = (MAGIC + struct.pack(">BBI", VERSION, mode, chunk_size)
              + nonce_prefix + mode_part)
    aead = AESGCM(data_key)

    out, tmp, dest = _atomic_output(dest, overwrite)
    try:
        with open(src, "rb") as fin, out:
            out.write(header)
            index = 0
            cur = fin.read(chunk_size)
            while True:
                nxt = fin.read(chunk_size)
                final = len(nxt) == 0
                out.write(aead.encrypt(_nonce(nonce_prefix, index), cur,
                                       _aad(header, index, final)))
                if final:
                    break
                cur, index = nxt, index + 1
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest


# ---------------------------------------------------------------- decrypt

def _parse_header(f):
    fixed = _read_exact(f, 4 + 1 + 1 + 4 + 4)
    if fixed[:4] != MAGIC:
        raise FormatError("not an SFET file (bad magic)")
    version, mode, chunk_size = struct.unpack(">BBI", fixed[4:10])
    if version != VERSION:
        raise FormatError(f"unsupported version {version}")
    if not 0 < chunk_size <= MAX_CHUNK:
        raise FormatError("invalid chunk size in header")
    nonce_prefix = fixed[10:14]

    if mode == MODE_RSA:
        raw_len = _read_exact(f, 2)
        (wlen,) = struct.unpack(">H", raw_len)
        if not 0 < wlen <= 1024:
            raise FormatError("invalid wrapped key length")
        wrapped = _read_exact(f, wlen)
        header = fixed + raw_len + wrapped
        return header, mode, chunk_size, nonce_prefix, {"wrapped": wrapped}
    if mode == MODE_PASSWORD:
        rest = _read_exact(f, 16 + 3)
        salt = rest[:16]
        log2_n, r, p = struct.unpack(">BBB", rest[16:])
        if not (SCRYPT_MIN_LOG2_N <= log2_n <= SCRYPT_MAX_LOG2_N
                and 1 <= r <= SCRYPT_MAX_R and 1 <= p <= SCRYPT_MAX_P):
            raise FormatError("scrypt parameters out of allowed range")
        header = fixed + rest
        return header, mode, chunk_size, nonce_prefix, {
            "salt": salt, "log2_n": log2_n, "r": r, "p": p}
    raise FormatError(f"unknown mode {mode}")


def _decrypt_stream(fin, sink, *, private_key=None, password=None):
    header, mode, chunk_size, nonce_prefix, meta = _parse_header(fin)

    try:
        if mode == MODE_RSA:
            if private_key is None:
                raise DecryptionError("this file needs an RSA private key")
            data_key = private_key.decrypt(meta["wrapped"], _OAEP)
        else:
            if password is None:
                raise DecryptionError("this file needs a password")
            data_key = _derive_key(password, meta["salt"], meta["log2_n"],
                                   meta["r"], meta["p"])
    except DecryptionError:
        raise
    except Exception as exc:  # RSA unwrap failure (wrong key)
        raise DecryptionError("could not recover the file key (wrong key?)") from exc

    aead = AESGCM(data_key)
    enc_chunk = chunk_size + TAG_LEN
    index = 0
    cur = fin.read(enc_chunk)
    if len(cur) < TAG_LEN:
        raise DecryptionError("file is truncated")
    while True:
        nxt = fin.read(enc_chunk)
        final = len(nxt) == 0
        try:
            plain = aead.decrypt(_nonce(nonce_prefix, index), cur,
                                 _aad(header, index, final))
        except InvalidTag as exc:
            raise DecryptionError(
                "authentication failed: wrong password/key, or the file was "
                "modified or truncated") from exc
        sink(plain)
        if final:
            return
        if len(nxt) < TAG_LEN:
            raise DecryptionError("file is truncated")
        cur, index = nxt, index + 1


def decrypt_file(src, dest, *, private_key=None, password=None, overwrite=False):
    """Decrypt `src` to `dest`. Output is created only if the entire file verifies."""
    out, tmp, dest = _atomic_output(dest, overwrite)
    try:
        with open(src, "rb") as fin, out:
            _decrypt_stream(fin, out.write, private_key=private_key, password=password)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest


def verify_file(src, *, private_key=None, password=None):
    """Check integrity/authenticity of an encrypted file without writing plaintext."""
    with open(src, "rb") as fin:
        _decrypt_stream(fin, lambda _b: None, private_key=private_key, password=password)
    return True


# ---------------------------------------------------------------- hashing

def sha256_file(path, block=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(block):
            h.update(chunk)
    return h.hexdigest()
