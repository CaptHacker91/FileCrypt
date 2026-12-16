import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sfet.crypto import (DecryptionError, FormatError, decrypt_file,  # noqa: E402
                         encrypt_file, sha256_file, verify_file)
from sfet.keys import generate_keypair, load_private_key, load_public_key  # noqa: E402
from sfet import cli  # noqa: E402

PW = "correct horse battery staple"


class SfetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kdir = tempfile.mkdtemp()
        cls.priv, cls.pub = generate_keypair(cls.kdir, "t", PW)
        cls.other_priv, _ = generate_keypair(cls.kdir, "other", PW)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def _file(self, data, name="plain.bin"):
        p = self.tmp / name
        p.write_bytes(data)
        return p

    def _roundtrip_rsa(self, data, chunk):
        src = self._file(data)
        enc = encrypt_file(src, self.tmp / "e.sfet", public_key=load_public_key(self.pub),
                           chunk_size=chunk, overwrite=True)
        out = decrypt_file(enc, self.tmp / "d.bin", private_key=load_private_key(self.priv, PW),
                           overwrite=True)
        self.assertEqual(out.read_bytes(), data)

    def test_roundtrip_rsa_sizes(self):
        for size in (0, 1, 15, 16, 17, 1000, 1024, 1025, 4096, 5000):
            with self.subTest(size=size):
                self._roundtrip_rsa(os.urandom(size), chunk=1024)

    def test_roundtrip_password(self):
        data = os.urandom(5000)
        src = self._file(data)
        enc = encrypt_file(src, self.tmp / "e.sfet", password=PW, chunk_size=1024)
        out = decrypt_file(enc, self.tmp / "d.bin", password=PW)
        self.assertEqual(out.read_bytes(), data)

    def test_ciphertext_differs_each_time(self):
        src = self._file(b"same data")
        a = encrypt_file(src, self.tmp / "a.sfet", password=PW).read_bytes()
        b = encrypt_file(src, self.tmp / "b.sfet", password=PW).read_bytes()
        self.assertNotEqual(a, b)

    def test_wrong_password_fails_and_leaves_no_output(self):
        enc = encrypt_file(self._file(b"secret"), self.tmp / "e.sfet", password=PW)
        with self.assertRaises(DecryptionError):
            decrypt_file(enc, self.tmp / "d.bin", password="wrong")
        self.assertFalse((self.tmp / "d.bin").exists())
        self.assertEqual([p for p in self.tmp.iterdir() if p.suffix == ".tmp"], [])

    def test_wrong_rsa_key_fails(self):
        enc = encrypt_file(self._file(b"secret"), self.tmp / "e.sfet",
                           public_key=load_public_key(self.pub))
        with self.assertRaises(DecryptionError):
            decrypt_file(enc, self.tmp / "d.bin",
                         private_key=load_private_key(self.other_priv, PW))

    def test_tamper_detected(self):
        enc = encrypt_file(self._file(os.urandom(3000)), self.tmp / "e.sfet",
                           password=PW, chunk_size=1024)
        raw = bytearray(enc.read_bytes())
        raw[-20] ^= 0x01  # flip a bit inside the last chunk
        enc.write_bytes(raw)
        with self.assertRaises(DecryptionError):
            verify_file(enc, password=PW)

    def test_header_tamper_detected(self):
        enc = encrypt_file(self._file(os.urandom(100)), self.tmp / "e.sfet", password=PW)
        raw = bytearray(enc.read_bytes())
        raw[11] ^= 0x01  # nonce prefix lives in the authenticated header
        enc.write_bytes(raw)
        with self.assertRaises(DecryptionError):
            verify_file(enc, password=PW)

    def test_truncation_detected(self):
        chunk = 1024
        enc = encrypt_file(self._file(os.urandom(chunk * 3)), self.tmp / "e.sfet",
                           password=PW, chunk_size=chunk)
        raw = enc.read_bytes()
        # drop the final chunk exactly: earlier chunks are valid, but the final flag is missing
        enc.write_bytes(raw[: -(chunk + 16)])
        with self.assertRaises(DecryptionError):
            verify_file(enc, password=PW)

    def test_chunk_reorder_detected(self):
        chunk = 64
        enc = encrypt_file(self._file(os.urandom(chunk * 4)), self.tmp / "e.sfet",
                           password=PW, chunk_size=chunk)
        raw = enc.read_bytes()
        hdr = len(raw) - 4 * (chunk + 16)
        c = [raw[hdr + i * (chunk + 16): hdr + (i + 1) * (chunk + 16)] for i in range(4)]
        enc.write_bytes(raw[:hdr] + c[1] + c[0] + c[2] + c[3])
        with self.assertRaises(DecryptionError):
            verify_file(enc, password=PW)

    def test_not_an_sfet_file(self):
        with self.assertRaises(FormatError):
            verify_file(self._file(b"hello world, definitely not sfet"), password=PW)

    def test_refuses_overwrite(self):
        src = self._file(b"x")
        encrypt_file(src, self.tmp / "e.sfet", password=PW)
        with self.assertRaises(FileExistsError):
            encrypt_file(src, self.tmp / "e.sfet", password=PW)

    def test_private_key_permissions_and_encryption(self):
        self.assertEqual(oct(self.priv.stat().st_mode & 0o777), oct(0o600))
        self.assertIn(b"ENCRYPTED PRIVATE KEY", self.priv.read_bytes())
        with self.assertRaises(Exception):
            load_private_key(self.priv, "wrong")

    def test_sha256_matches_known_vector(self):
        p = self._file(b"abc")
        self.assertEqual(
            sha256_file(p),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_cli_end_to_end_password(self):
        os.environ["SFET_PASSWORD"] = PW
        try:
            src = self._file(b"cli data")
            self.assertEqual(cli.main(["encrypt", str(src)]), 0)
            enc = Path(str(src) + ".sfet")
            self.assertTrue(enc.exists())
            self.assertEqual(cli.main(["verify", str(enc)]), 0)
            out = self.tmp / "restored.bin"
            self.assertEqual(cli.main(["decrypt", str(enc), "-o", str(out)]), 0)
            self.assertEqual(out.read_bytes(), b"cli data")
        finally:
            os.environ.pop("SFET_PASSWORD")


if __name__ == "__main__":
    unittest.main()
