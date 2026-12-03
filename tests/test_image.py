"""Host UFI1 contract and canonical key encoding interop with OpenSSL."""
import hashlib
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "uff_image.py"
SPEC = importlib.util.spec_from_file_location("uff_image", SCRIPT)
image = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(image)


class HostImage(unittest.TestCase):
    def setUp(self):
        self.space = tempfile.TemporaryDirectory()
        self.addCleanup(self.space.cleanup)
        self.root = Path(self.space.name)
        self.private = self.root / "signer.pem"
        self.public_path = self.root / "signer.sec1"
        image.keygen(self.private, self.public_path)
        self.public = self.public_path.read_bytes()

    def test_independent_wire_layout_and_signed_scope(self):
        payload = bytes(range(251)) * 3
        args = dict(vendor=19, product=22, component=7, key_id=4,
                    version="2.0.0-rc.1+AB", counter=13,
                    link_address=0x8040200, envelope_size=512,
                    hw_min=1, hw_max=9, min_boot="0.4.1", kind=1)
        data = image.pack_image(self.private, payload, **args)
        self.assertEqual(b"UFI1", data[:4])
        self.assertEqual((1, 96, 512, len(payload)),
                         struct.unpack_from("<HHII", data, 4))
        self.assertEqual(hashlib.sha256(payload).digest(), data[56:88])
        self.assertEqual(payload, data[512:])
        self.assertEqual(13, image.verify_image(data, self.public)["security_counter"])
        self.assertEqual(hashlib.sha256(data[:448]).hexdigest(),
                         image.verify_image(data, self.public)["manifest_digest"])
        for index in [16, 24, 36, 40, 48, 56, 96, 448, len(data) - 1]:
            with self.subTest(index=index):
                altered = bytearray(data)
                altered[index] ^= 1
                with self.assertRaises(ValueError):
                    image.verify_image(bytes(altered), self.public)
        for altered in [data[:-1], data + b"x"]:
            with self.assertRaises(ValueError):
                image.verify_image(altered, self.public)

    def test_streamed_files_match_memory_api_and_publish_atomically(self):
        payload = self.root / "payload.bin"
        output = self.root / "image.ufi"
        data = bytes(range(251)) * 1049
        payload.write_bytes(data)
        options = dict(vendor=7, product=9, component=2, key_id=19, version="1.0.0",
                       counter=42, link_address=0x08010200)
        image.pack_file(self.private, payload, output, **options)
        info = image.verify_image(output.read_bytes(), self.public)
        self.assertEqual(info, image.inspect_file(output, self.public))
        self.assertEqual(info, image.inspect_file(output))
        original = output.read_bytes()
        with self.assertRaises(ValueError):
            image.pack_file(self.private, payload, output, **{**options, "version": "bad"})
        self.assertEqual(original, output.read_bytes())
        with self.assertRaises(ValueError):
            image.pack_file(self.private, payload, self.private, **options)
        output.write_bytes(original + b"x")
        with self.assertRaises(ValueError):
            image.inspect_file(output, self.public)
        output.write_bytes(original[:-1])
        with self.assertRaises(ValueError):
            image.inspect_file(output)

    def test_pack_releases_temporary_name_on_commit(self):
        from unittest.mock import patch
        source, output = self.root / "payload.bin", self.root / "image.ufi"
        source.write_bytes(b"application")
        real_replace = os.replace
        foreign = []

        def reuse_name(src, dst):
            real_replace(src, dst)
            path = Path(src)
            path.write_bytes(b"another writer")
            foreign.append(path)

        with patch("os.replace", reuse_name):
            image.pack_file(self.private, source, output, vendor=1, product=2, component=1,
                            key_id=4, version="1.0.0", counter=1, link_address=0x08010200)
        self.assertEqual(foreign[0].read_bytes(), b"another writer")
        self.assertEqual(image.inspect_file(output, self.public)["version"], "1.0.0")

    def test_keygen_exclusive_and_correct_curve(self):
        original = self.private.read_bytes()
        with self.assertRaises((FileExistsError, ValueError)):
            image.keygen(self.private, self.public_path)
        self.assertEqual(original, self.private.read_bytes())
        self.assertEqual(65, len(self.public))
        self.assertEqual(4, self.public[0])
        if os.name == "posix":
            self.assertEqual(0, self.private.stat().st_mode & 0o077)
        other = self.root / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:secp384r1", "-out", str(other)],
                       check=True, capture_output=True)
        with self.assertRaises(ValueError):
            image.sign_bytes(other, b"release")
        sig = image.sign_bytes(self.private, b"release")
        self.assertTrue(image.verify_bytes(self.public, b"release", sig))
        self.assertFalse(image.verify_bytes(self.public, b"other", sig))
        self.assertFalse(image.verify_bytes(b"", b"release", sig))

    def test_semver_precedence_invalid_and_equal_builds(self):
        versions = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta",
                    "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
                    "1.0.0-rc.1", "1.0.0", "1.0.10", "10.0.0"]
        self.assertEqual(versions, sorted(reversed(versions), key=image.parse_semver))
        self.assertEqual(image.parse_semver("1.2.3+build.09"), image.parse_semver("1.2.3"))
        for version in ["01.2.3", "1.2", "1.2.3-x..y", "1.2.3-01",
                        "1.2.3+", "1.2.3-a+b+c", "1.2.3-α", "1.2.3\n"]:
            with self.subTest(version=version), self.assertRaises(ValueError):
                image.parse_semver(version)


if __name__ == "__main__":
    unittest.main()
