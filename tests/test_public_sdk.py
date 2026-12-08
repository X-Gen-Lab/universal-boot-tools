"""The public SDK and installed profiles must work outside Studio."""
import tempfile
import unittest
from pathlib import Path
from intelhex import IntelHex
from uff_tools.api import ImageRequest, board_profile, build_image, generate_development_key, reference_boards, verify_image


class PublicSdkTests(unittest.TestCase):
    def test_addressed_image_and_signature(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, image = root / "app.hex", root / "app.ufi"
            private, public = root / "dev.pem", root / "dev.sec1"
            generate_development_key(private, public)
            IntelHex({0x800: 1, 0x804: 2}).write_hex_file(str(source))
            request = ImageRequest(1, 1, 1, 1, "1.2.0", 7, 0x800)
            result = build_image(source, image, private, request, capacity=5)
            self.assertEqual(verify_image(image, public.read_bytes()), result)
            self.assertEqual(image.read_bytes()[-5:], b"\x01\xff\xff\xff\x02")
            with self.assertRaisesRegex(ValueError, "ADDRESS_RANGE"):
                build_image(source, image, private, request, capacity=4)

    def test_traced_build_binds_exact_bytes_and_excludes_private_key(self):
        from hashlib import sha256
        from uff_tools.api import build_traced_image
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, out, key = root / "input.bin", root / "result.ufi", root / "private.pem"
            generate_development_key(key, root / "public.sec1")
            source.write_bytes(b"test firmware")
            request = ImageRequest(1, 1, 1, 7, "1.0.0", 2, (1 << 64) - 1)
            record = build_traced_image(source, out, key, request, capacity=128)
            self.assertEqual(record["source_digest"], sha256(source.read_bytes()).hexdigest())
            self.assertEqual(record["artifact_digest"], sha256(out.read_bytes()).hexdigest())
            self.assertEqual(record["signing_key_id"], 7)
            self.assertNotIn(str(key), str(record))
            with self.assertRaisesRegex(ValueError, "OUTPUT_OVERLAP"):
                build_traced_image(source, key, key, request, capacity=128)

    def test_signed_input_cannot_be_a_key_alias_or_copy(self):
        from uff_tools.api import build_traced_image
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            key, source, copy = root / "key.pem", root / "alias.bin", root / "copy.bin"
            generate_development_key(key, root / "public.sec1")
            source.hardlink_to(key)
            copy.write_bytes(key.read_bytes())
            out = root / "result.ufi"
            out.write_bytes(b"previous")
            request = ImageRequest(1, 1, 1, 1, "1.0.0", 1, (1 << 64) - 1)
            for build in (build_image, build_traced_image):
                for candidate in (key, source, copy):
                    with self.assertRaisesRegex(ValueError, "PRIVATE_INPUT"):
                        build(candidate, out, key, request, capacity=1024)
                    self.assertEqual(out.read_bytes(), b"previous")

    def test_shipped_board_compiler_and_facts(self):
        profiles = reference_boards()
        self.assertGreaterEqual(len(profiles), 2)
        for path in profiles:
            result = board_profile(path)
            self.assertEqual(result["addresses"]["primary"],
                             result["flash_base"] + result["partitions"]["primary"][0] + result["envelope_size"])
