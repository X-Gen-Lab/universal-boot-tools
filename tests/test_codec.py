"""Release data-plane round trips, authenticated context and resource limits."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import uff_codec as codec


class ReleaseCodecTest(unittest.TestCase):
    def setUp(self):
        self.base = b"abc" * 500
        self.image = self.base[:750] + b"zzz" + self.base[753:] + b"v"
        self.ctx = {"bases": {"old": self.base}, "keys": {"field": bytes(range(32))}}

    def test_independent_roundtrips_and_smaller_delta(self):
        for spec in ({}, {"compression": "zlib"}, {"delta": "xor-v1", "base_id": "old"},
                     {"delta": "xor-v1", "base_id": "old", "compression": "zlib"}):
            with self.subTest(spec=spec):
                wire, descriptor = codec.encode(self.image, spec, self.ctx, 2000)
                self.assertEqual(self.image, codec.decode(wire, descriptor, self.ctx, 2000))
                self.assertEqual(hashlib.sha256(self.image).hexdigest(), descriptor["decoded_sha256"])
        self.assertLess(len(wire), 100)

    def test_all_transforms_bind_descriptor_and_fail_for_wrong_context(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            self.skipTest("AES-GCM optional dependency unavailable")
        spec = {"delta": "xor-v1", "base_id": "old", "compression": "zlib",
                "encryption": "aes-256-gcm", "key_id": "field"}
        wire, descriptor = codec.encode(self.image, spec, self.ctx, 2000)
        self.assertEqual(self.image, codec.decode(wire, descriptor, self.ctx, 2000))
        second, _ = codec.encode(self.image, spec, self.ctx, 2000)
        self.assertNotEqual(wire, second)
        self.assertRaises(ValueError, codec.decode, wire[:-1], descriptor, self.ctx, 2000)
        self.assertRaises(ValueError, codec.decode, wire, {**descriptor, "key_id": "alias"},
                          {**self.ctx, "keys": {"alias": bytes(range(32))}}, 2000)
        self.assertRaises(ValueError, codec.decode, wire, descriptor,
                          {**self.ctx, "bases": {"old": b"wrong"}}, 2000)
        self.assertRaises(ValueError, codec.decode, wire, descriptor, self.ctx, 100)

    def test_rejects_trailing_streams_limits_digests_and_unknown_flags(self):
        wire, d = codec.encode(self.image, {"compression": "zlib"}, self.ctx, 2000)
        for bad_wire, bad_desc in [(wire + wire, d), (wire[:-1], d),
                                   (wire, {**d, "decoded_size": 5}),
                                   (wire, {**d, "extra": 1}),
                                   (wire, {**d, "decoded_sha256": "f" * 64})]:
            with self.subTest(bad_desc=bad_desc), self.assertRaises(ValueError):
                codec.decode(bad_wire, bad_desc, self.ctx, 2000)
        self.assertRaises(ValueError, codec.encode, self.image, {"url": "/private"}, {}, 2000)
        self.assertRaises(ValueError, codec.encode, self.image, {"delta": "other"}, {}, 2000)
        self.assertRaises(ValueError, codec.encode, self.image, {"key_id": "unexpected"}, {}, 2000)


if __name__ == "__main__":
    unittest.main()
