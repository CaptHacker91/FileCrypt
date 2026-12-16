"""Command-line interface for the Secure File Encryption Tool."""

import argparse
import getpass
import hmac
import os
import sys
from pathlib import Path

from . import __version__
from .crypto import (DecryptionError, FormatError, decrypt_file, encrypt_file,
                     sha256_file, verify_file)
from .keys import generate_keypair, load_private_key, load_public_key

SUFFIX = ".sfet"


def _password(prompt, confirm=False):
    """Read a password from SFET_PASSWORD (automation) or an interactive prompt."""
    env = os.environ.get("SFET_PASSWORD")
    if env:
        return env
    pw = getpass.getpass(prompt)
    if confirm and pw != getpass.getpass("Confirm password: "):
        raise SystemExit("error: passwords do not match")
    if not pw:
        raise SystemExit("error: empty password")
    return pw


def _default_encrypt_out(src):
    return Path(str(src) + SUFFIX)


def _default_decrypt_out(src):
    src = Path(src)
    if src.suffix == SUFFIX:
        return src.with_suffix("")
    raise SystemExit("error: cannot infer output name; use -o")


def cmd_keygen(a):
    pw = _password("Passphrase to protect the private key: ", confirm=True)
    priv, pub = generate_keypair(a.out_dir, a.name, pw, force=a.force)
    print(f"private key (encrypted, 0600): {priv}")
    print(f"public key:                    {pub}")
    print("Keep the private key and its passphrase safe. Losing either means "
          "the data cannot be recovered.")


def cmd_encrypt(a):
    out = a.output or _default_encrypt_out(a.input)
    if a.pubkey:
        dest = encrypt_file(a.input, out, public_key=load_public_key(a.pubkey),
                            overwrite=a.force)
    else:
        pw = _password("Password: ", confirm=True)
        dest = encrypt_file(a.input, out, password=pw, overwrite=a.force)
    print(f"encrypted -> {dest}")
    print(f"sha256(ciphertext) = {sha256_file(dest)}")


def _auth_kwargs(a):
    if a.privkey:
        pw = _password("Private key passphrase: ")
        return {"private_key": load_private_key(a.privkey, pw)}
    return {"password": _password("Password: ")}


def cmd_decrypt(a):
    out = a.output or _default_decrypt_out(a.input)
    dest = decrypt_file(a.input, out, overwrite=a.force, **_auth_kwargs(a))
    print(f"decrypted -> {dest}")


def cmd_verify(a):
    verify_file(a.input, **_auth_kwargs(a))
    print("OK: file is authentic and unmodified")


def cmd_hash(a):
    digest = sha256_file(a.input)
    if a.expect:
        if hmac.compare_digest(digest, a.expect.lower()):
            print(f"OK: sha256 matches ({digest})")
            return 0
        print(f"MISMATCH: got {digest}", file=sys.stderr)
        return 1
    print(digest)
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="sfet", description="Secure File Encryption Tool (AES-256-GCM + RSA)")
    p.add_argument("--version", action="version", version=f"sfet {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate an RSA-3072 keypair")
    k.add_argument("--out-dir", default="keys")
    k.add_argument("--name", default="sfet")
    k.add_argument("--force", action="store_true")
    k.set_defaults(fn=cmd_keygen)

    e = sub.add_parser("encrypt", help="encrypt a file")
    e.add_argument("input")
    e.add_argument("-o", "--output")
    e.add_argument("--pubkey", help="RSA public key (hybrid mode); omit for password mode")
    e.add_argument("--force", action="store_true")
    e.set_defaults(fn=cmd_encrypt)

    for name, fn, helptext in (("decrypt", cmd_decrypt, "decrypt a file"),
                               ("verify", cmd_verify, "verify integrity without writing output")):
        d = sub.add_parser(name, help=helptext)
        d.add_argument("input")
        if name == "decrypt":
            d.add_argument("-o", "--output")
            d.add_argument("--force", action="store_true")
        d.add_argument("--privkey", help="RSA private key; omit for password mode")
        d.set_defaults(fn=fn)

    h = sub.add_parser("hash", help="SHA-256 of a file, optionally compare to an expected digest")
    h.add_argument("input")
    h.add_argument("--expect", help="expected hex digest")
    h.set_defaults(fn=cmd_hash)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args) or 0
    except (DecryptionError, FormatError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (FileExistsError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
