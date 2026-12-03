"""Coverage for authenticated release metadata and host transaction semantics."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from uff_release import ReleaseError, check_dependency, order_components


class DependencyTests(unittest.TestCase):
    def test_semver_precedence_and_strict_spelling(self):
        self.assertTrue(check_dependency("1.2.0+build.5", ">=1.1.9,<2.0.0"))
        self.assertFalse(check_dependency("1.2.0-alpha.9", ">=1.2.0"))
        self.assertTrue(check_dependency("1.2.0-alpha.10", ">1.2.0-alpha.9"))
        for expression in ("1.0", "~1.2", ">=01.0.0", ">=1.2.0,"):
            with self.subTest(expression=expression), self.assertRaises(ReleaseError):
                check_dependency("1.3.0", expression)

    def test_graph_rejects_cycles_missing_and_unsatisfied_components(self):
        a = {"name": "power", "version": "1.0.0", "requires": {}}
        b = {"name": "chassis", "version": "2.0.0",
             "requires": {"power": ">=1.0.0"}}
        self.assertEqual(order_components([b, a]), ["power", "chassis"])
        for requirement in ({"missing": "==2.0.0"}, {"power": ">1.0.0"},
                            {"chassis": "==2.0.0"}):
            with self.subTest(requirement=requirement), self.assertRaises(ReleaseError):
                order_components([a, dict(b, requires=requirement)])


class AuthenticatedReleaseTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from uff_image import keygen, pack_image
        from uff_release import Deployment, build, canonical

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("site", "image"):
            keygen(self.root / (name + ".pem"), self.root / (name + ".sec1"))
        self.site_path = self.root / "deployment.json"
        self.spec_path = self.root / "release.json"
        self.package = self.root / "package.ufr"
        site = {"fleet": "demo", "release_keys": {
            "9": {"public": "site.sec1", "revoked": False}}, "targets": {}}
        spec = {"fleet": "demo", "sequence": 8, "version": "3.0.0-beta.2",
                "components": []}
        for idx, name in enumerate(("chassis", "power"), start=1):
            image = pack_image(self.root / "image.pem", b"payload" * 200,
                               vendor=1, product=4, component=idx, key_id=7,
                               version="1.2.4", counter=10, link_address=0xffffffff_ffffffff)
            (self.root / (name + ".ufi")).write_bytes(image)
            site["targets"][name] = {"vendor_id": 1, "product_id": 4,
                                     "component_id": idx, "keys": {
                                         "7": {"public": "image.sec1", "revoked": False}}}
            spec["components"].append({"name": name, "image": name + ".ufi",
                                       "encoding": {"compression": "zlib"},
                                       "requires": {"power": ">=1.0.0"} if idx == 1 else {}})
        self.site_path.write_bytes(canonical(site))
        self.spec_path.write_bytes(canonical(spec))
        self.site = Deployment.load(self.site_path)
        build(self.spec_path, self.site, 9, self.root / "site.pem", self.package)

    def test_two_signed_members_are_restored_and_verified(self):
        from uff_release import verify
        bundle = verify(self.package, self.site)
        self.assertEqual(["power", "chassis"], bundle.order)
        self.assertEqual(bundle.images["power"], (self.root / "power.ufi").read_bytes())
        self.assertEqual(bundle.fields["power"]["version"], "1.2.4")
        wire = bundle.manifest["components"][0]
        self.assertLess(wire["wire_size"], wire["size"])

    def test_tamper_truncation_trailing_data_and_wrong_root(self):
        from uff_release import PREFIX, verify
        raw = self.package.read_bytes()
        _, _, length = PREFIX.unpack_from(raw)
        for offset in (0, 5, PREFIX.size + 4, PREFIX.size + length, len(raw) - 1):
            changed = bytearray(raw)
            changed[offset] ^= 1
            self.package.write_bytes(changed)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                verify(self.package, self.site)
        for changed in (raw[:-1], raw + b"unexpected"):
            self.package.write_bytes(changed)
            with self.assertRaises(ValueError):
                verify(self.package, self.site)
        self.package.write_bytes(raw)
        self.site.release_keys["9"]["revoked"] = True
        with self.assertRaises(ValueError):
            verify(self.package, self.site)

    def test_release_signature_cannot_override_board_key_or_role(self):
        from uff_release import verify
        self.site.targets["power"]["keys"]["7"]["revoked"] = True
        with self.assertRaises(ValueError):
            verify(self.package, self.site)
        self.site.targets["power"]["keys"]["7"]["revoked"] = False
        self.site.targets["power"]["component_id"] = 30
        with self.assertRaises(ValueError):
            verify(self.package, self.site)

    def test_authenticated_outer_metadata_must_match_inner_image(self):
        from uff_image import sign_bytes
        from uff_release import DOMAIN, MAGIC, PREFIX, canonical, decode_json, verify
        data = self.package.read_bytes()
        _, _, length = PREFIX.unpack_from(data)
        manifest = decode_json(data[PREFIX.size:PREFIX.size + length])
        manifest["components"][0]["security_counter"] += 1
        encoded = canonical(manifest)
        prefix = PREFIX.pack(MAGIC, 9, len(encoded))
        signature = sign_bytes(self.root / "site.pem", DOMAIN + prefix + encoded)
        self.package.write_bytes(prefix + encoded + signature + data[PREFIX.size + length + 64:])
        with self.assertRaisesRegex(ReleaseError, "disagree"):
            verify(self.package, self.site)

    def test_signed_encrypted_delta_uses_locally_provisioned_files(self):
        import importlib.util
        import secrets
        from uff_release import Deployment, build, canonical, decode_json, verify
        if importlib.util.find_spec("cryptography") is None:
            self.skipTest("optional cryptography backend unavailable")
        (self.root / "key.bin").write_bytes(secrets.token_bytes(32))
        (self.root / "baseline.ufi").write_bytes((self.root / "chassis.ufi").read_bytes() + b"tail")
        spec = decode_json(self.spec_path.read_bytes())
        spec["components"][0]["encoding"] = {"delta": "xor-v1", "base_id": "baseline",
                                             "compression": "zlib", "encryption": "aes-256-gcm",
                                             "key_id": "field"}
        site = decode_json(self.site_path.read_bytes())
        site["codecs"] = {"bases": {"baseline": "baseline.ufi"}, "keys": {"field": "key.bin"}}
        self.site_path.write_bytes(canonical(site))
        self.spec_path.write_bytes(canonical(spec))
        configured = Deployment.load(self.site_path)
        build(self.spec_path, configured, 9, self.root / "site.pem", self.package)
        self.assertEqual(verify(self.package, configured).images["chassis"],
                         (self.root / "chassis.ufi").read_bytes())
        with self.assertRaises(ValueError):
            verify(self.package, self.site)
        (self.root / "baseline.ufi").write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            verify(self.package, configured)

    def test_build_preserves_existing_signing_and_image_inputs(self):
        import os
        from uff_release import build
        alias = self.root / "key-alias"
        os.link(self.root / "site.pem", alias)
        for path in (self.root / "site.pem", alias, self.spec_path, self.site_path,
                     self.root / "power.ufi", self.root / "site.sec1"):
            before = path.read_bytes()
            with self.subTest(path=path), self.assertRaises(ReleaseError):
                build(self.spec_path, self.site, 9, self.root / "site.pem", path)
            self.assertEqual(path.read_bytes(), before)

    def test_plain_members_use_bounded_reads_and_support_explicit_none(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        from uff_image import FILE_CHUNK, pack_image
        from uff_release import build, canonical, decode_json, verify

        source = self.root / "power.ufi"
        raw = pack_image(self.root / "image.pem", b"payload" * 40001, vendor=1, product=4,
                         component=2, key_id=7, version="1.2.4", counter=10,
                         link_address=0xffffffffffffffff)
        source.write_bytes(raw)
        spec = decode_json(self.spec_path.read_bytes())
        spec["components"][1]["encoding"] = {"compression": "none"}
        self.spec_path.write_bytes(canonical(spec))
        original_open = Path.open
        requests = []

        @contextmanager
        def guarded(source_stream):
            with source_stream:
                class Reader:
                    def read(self, count=-1):
                        requests.append(count)
                        if not 0 <= count <= FILE_CHUNK:
                            raise AssertionError(f"unbounded image read of {count} bytes")
                        return source_stream.read(count)
                yield Reader()

        def open_file(path, *args, **kwargs):
            opened = original_open(path, *args, **kwargs)
            return guarded(opened) if path == source and args == ("rb",) else opened

        with patch.object(Path, "open", open_file):
            build(self.spec_path, self.site, 9, self.root / "site.pem", self.package)
        self.assertGreater(len(requests), 2)
        self.assertEqual(raw, verify(self.package, self.site).images["power"])

    def test_late_failure_preserves_existing_package_and_cleans_temporaries(self):
        from unittest.mock import patch
        from uff_release import build, canonical, decode_json

        spec = decode_json(self.spec_path.read_bytes())
        for item in spec["components"]:
            del item["encoding"]
        self.spec_path.write_bytes(canonical(spec))
        original = self.package.read_bytes()
        known = set(self.root.iterdir())
        with patch("uff_release.os.replace", side_effect=OSError("simulated rename failure")):
            with self.assertRaisesRegex(OSError, "rename failure"):
                build(self.spec_path, self.site, 9, self.root / "site.pem", self.package)
        with patch("uff_release.MAX_PAYLOAD", (self.root / "chassis.ufi").stat().st_size + 64):
            with self.assertRaisesRegex(ValueError, "limit"):
                build(self.spec_path, self.site, 9, self.root / "site.pem", self.package)
        # The second member is damaged after an earlier valid member was staged.
        source = self.root / "power.ufi"
        damaged = bytearray(source.read_bytes())
        damaged[-1] ^= 1
        source.write_bytes(damaged)
        with self.assertRaisesRegex(ReleaseError, "payload digest"):
            build(self.spec_path, self.site, 9, self.root / "site.pem", self.package)
        self.assertEqual(original, self.package.read_bytes())
        self.assertEqual(known, set(self.root.iterdir()))

    def test_committed_temp_name_can_be_reused_by_another_writer(self):
        import os
        import stat
        from unittest.mock import patch
        from uff_release import atomic_write

        real_replace, real_sync = os.replace, os.fsync
        foreign = []

        def reuse_name(src, dst):
            real_replace(src, dst)
            path = Path(src)
            path.write_bytes(b"unrelated new file")
            foreign.append(path)

        for fail_sync in (False, True):
            def sync(fd):
                if fail_sync and stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("directory sync failed")
                real_sync(fd)

            with self.subTest(fail_sync=fail_sync), patch("os.replace", reuse_name), patch("os.fsync", sync):
                if fail_sync:
                    with self.assertRaisesRegex(OSError, "directory sync"):
                        atomic_write(self.package, b"committed")
                else:
                    atomic_write(self.package, b"committed")
                self.assertEqual(self.package.read_bytes(), b"committed")
                self.assertEqual(foreign[-1].read_bytes(), b"unrelated new file")
