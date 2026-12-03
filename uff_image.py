#!/usr/bin/env python3
"""Pack, inspect and authenticate UFI1 firmware with Python and OpenSSL 3."""
from __future__ import annotations

import argparse
import hashlib
from importlib.metadata import distribution
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


HEADER = struct.Struct("<4sHH10IQ32sHHI")
MAX_ENVELOPE = 1024
MAX_VERSION = 63
RELOCATABLE = (1 << 64) - 1
U32_MAX = (1 << 32) - 1
SIGNATURE_SIZE = 64
FILE_CHUNK = 65536
VERSION = 0x8001
MINIMUM_BOOT = 0x8002
# DER SubjectPublicKeyInfo with id-ecPublicKey, prime256v1 and SEC1 point.
P256_SPKI = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
SEMVER = re.compile(
    rf"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    rf"(?:-({IDENTIFIERS}))?(?:\+({IDENTIFIERS}))?"
)


def parse_semver(value: str) -> tuple:
    """Return the SemVer precedence key, excluding build metadata."""
    match = SEMVER.fullmatch(value) if isinstance(value, str) and len(value) <= MAX_VERSION else None
    if match is None:
        raise ValueError(f"invalid UFI1 SemVer: {value!r}")
    prerelease = match[4]
    identifiers = []
    if prerelease:
        for identifier in prerelease.split("."):
            if identifier.isascii() and identifier.isdigit():
                if len(identifier) > 1 and identifier.startswith("0"):
                    raise ValueError("leading zero in numeric prerelease identifier")
                identifiers.append((0, int(identifier)))
            else:
                identifiers.append((1, identifier))
    return (int(match[1]), int(match[2]), int(match[3]), prerelease is None, tuple(identifiers))


def _openssl(args: list[str], data: bytes | None = None) -> bytes:
    operation = subprocess.run(["openssl", *args], input=data, capture_output=True, check=False)
    if operation.returncode:
        detail = operation.stderr.decode(errors="replace").strip()
        raise ValueError(f"OpenSSL {args[0]} failed: {detail}")
    return operation.stdout


def _point_from_der(der: bytes) -> bytes:
    if len(der) != len(P256_SPKI) + 65 or not der.startswith(P256_SPKI + b"\x04"):
        raise ValueError("a named-curve P-256 key with an uncompressed point is required")
    return der[len(P256_SPKI):]


def _exclusive_key(path: Path, mode: int, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def keygen(private: Path, public: Path) -> None:
    """Create a fresh development key and its 65-byte provisioning point."""
    private, public = Path(private), Path(public)
    if private.resolve() == public.resolve():
        raise ValueError("private and public key paths must differ")
    pem = _openssl(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1"])
    point = _point_from_der(_openssl(["pkey", "-pubout", "-outform", "DER"], pem))
    _exclusive_key(private, 0o600, pem)
    try:
        _exclusive_key(public, 0o644, point)
    except BaseException:
        private.unlink(missing_ok=True)
        raise


def _from_der_signature(der: bytes) -> bytes:
    if len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2:
        raise ValueError("invalid ECDSA signature sequence")
    index = 2
    parts = []
    for _ in range(2):
        if len(der) - index < 3 or der[index] != 2:
            raise ValueError("invalid ECDSA signature integer")
        length = der[index + 1]
        value = der[index + 2:index + 2 + length]
        if not value or len(value) != length or value[0] & 0x80:
            raise ValueError("invalid ECDSA signature scalar")
        if len(value) > 1 and value[0] == 0 and not value[1] & 0x80:
            raise ValueError("noncanonical ECDSA signature scalar")
        scalar = int.from_bytes(value, "big")
        if not 1 <= scalar < P256_ORDER:
            raise ValueError("P-256 signature scalar out of range")
        parts.append(scalar.to_bytes(32, "big"))
        index += 2 + length
    if index != len(der):
        raise ValueError("trailing ECDSA signature data")
    return b"".join(parts)


def _to_der_signature(raw: bytes) -> bytes:
    if len(raw) != SIGNATURE_SIZE:
        raise ValueError("invalid raw ES256 signature length")
    parts = bytearray()
    for raw_part in (raw[:32], raw[32:]):
        scalar = int.from_bytes(raw_part, "big")
        if not 1 <= scalar < P256_ORDER:
            raise ValueError("invalid P-256 signature scalar")
        encoded = raw_part.lstrip(b"\0")
        if encoded[0] & 0x80:
            encoded = b"\0" + encoded
        parts.extend(bytes([2, len(encoded)]) + encoded)
    return bytes([0x30, len(parts)]) + parts


def sign_bytes(private_path: Path, data: bytes) -> bytes:
    """Return raw ES256 r||s, using the selected local P-256 signing key."""
    key = str(private_path)
    _point_from_der(_openssl(["pkey", "-in", key, "-passin", "pass:",
                              "-pubout", "-outform", "DER", "-ec_conv_form", "uncompressed"]))
    return _from_der_signature(_openssl(["dgst", "-sha256", "-sign", key, "-passin", "pass:"], data))


def verify_bytes(public: bytes, data: bytes, signature: bytes) -> bool:
    """Verify raw ES256 using only the out-of-band SEC1 public key."""
    if len(public) != 65 or public[0] != 4:
        return False
    try:
        der_signature = _to_der_signature(signature)
    except ValueError:
        return False
    with tempfile.TemporaryDirectory() as directory:
        keyfile, sigfile = Path(directory) / "public.der", Path(directory) / "signature.der"
        keyfile.write_bytes(P256_SPKI + public)
        sigfile.write_bytes(der_signature)
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(keyfile), "-keyform", "DER",
             "-signature", str(sigfile)], input=data, capture_output=True, check=False)
        return result.returncode == 0


def _uint(value: int, bits: int) -> int:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"unsigned {bits}-bit integer required")
    return value


def _make_envelope(private: Path, size: int, digest: bytes, *, vendor: int, product: int,
               component: int, key_id: int, version: str, counter: int,
               link_address: int, envelope_size: int = 512, hw_min: int = 0,
               hw_max: int = U32_MAX, min_boot: str = "0.0.0", kind: int = 1, signer=None) -> bytes:
    """Sign the exact length and digest of a nonempty payload."""
    parse_semver(version)
    parse_semver(min_boot)
    if not 0 < size <= U32_MAX or hw_min > hw_max or kind not in (1, 2):
        raise ValueError("invalid payload, hardware range or image kind")
    meta = b"".join(struct.pack("<HH", tag, len(text)) + text.encode("ascii")
                    for tag, text in ((VERSION, version), (MINIMUM_BOOT, min_boot)))
    minimum = HEADER.size + len(meta) + SIGNATURE_SIZE
    if not minimum <= envelope_size <= MAX_ENVELOPE:
        raise ValueError(f"envelope size must be in [{minimum}, {MAX_ENVELOPE}]")
    fields = (envelope_size, size, vendor, product, component, hw_min,
              hw_max, counter, key_id, len(meta))
    header = HEADER.pack(b"UFI1", 1, HEADER.size, *(_uint(x, 32) for x in fields),
                         _uint(link_address, 64), digest, kind, 0, 0)
    signed = (header + meta).ljust(envelope_size - SIGNATURE_SIZE, b"\0")
    signature = signer.sign(signed) if signer is not None else sign_bytes(private, signed)
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_SIZE:
        raise ValueError("invalid ES256 provider signature")
    return signed + signature


def pack_image(private: Path, payload: bytes, **options) -> bytes:
    """Pack an in-memory payload under the same signing contract as pack_file."""
    return _make_envelope(private, len(payload), hashlib.sha256(payload).digest(), **options) + payload


def _decode_envelope(data: bytes) -> dict:
    """Decode the complete fixed and variable envelope at the start of data."""
    if len(data) < HEADER.size:
        raise ValueError("truncated UFI1 header")
    (magic, version, fixed, envelope, payload_size, vendor, product, component,
     hw_min, hw_max, counter, key_id, meta_size, address, payload_digest, kind,
     reserved16, reserved32) = HEADER.unpack_from(data)
    if (magic, version, fixed) != (b"UFI1", 1, HEADER.size):
        raise ValueError("unsupported UFI1 header")
    signed_end = envelope - SIGNATURE_SIZE
    if not HEADER.size <= signed_end or envelope > MAX_ENVELOPE or len(data) < envelope:
        raise ValueError("invalid UFI1 image length")
    if not payload_size or hw_min > hw_max or kind not in (1, 2) or reserved16 or reserved32:
        raise ValueError("invalid UFI1 header fields")
    end = HEADER.size + meta_size
    if end > signed_end or any(data[end:signed_end]):
        raise ValueError("invalid UFI1 metadata size or reserved padding")
    pos = HEADER.size
    versions = {}
    while pos < end:
        if end - pos < 4:
            raise ValueError("truncated TLV header")
        tag, length = struct.unpack_from("<HH", data, pos)
        pos += 4
        if length > end - pos:
            raise ValueError("truncated TLV value")
        if tag in (VERSION, MINIMUM_BOOT):
            if tag in versions:
                raise ValueError("duplicate version TLV")
            value = data[pos:pos + length].decode("ascii")
            parse_semver(value)
            versions[tag] = value
        elif tag & 0x8000:
            raise ValueError("unknown critical TLV")
        pos += length
    if len(versions) != 2:
        raise ValueError("missing required UFI1 version TLV")
    return dict(vendor_id=vendor, product_id=product, component_id=component,
                hardware_min=hw_min, hardware_max=hw_max, security_counter=counter,
                key_id=key_id, link_address=address, kind=kind,
                envelope_size=envelope, payload_size=payload_size,
                version=versions[VERSION], minimum_boot=versions[MINIMUM_BOOT],
                payload_digest=payload_digest.hex(),
                manifest_digest=hashlib.sha256(data[:signed_end]).hexdigest())


def inspect_image(data: bytes) -> dict:
    """Describe an exact full image; inspection alone does not authenticate."""
    info = _decode_envelope(data)
    if len(data) != info["envelope_size"] + info["payload_size"]:
        raise ValueError("invalid UFI1 image length")
    return info


def _verify_envelope(data: bytes, info: dict, public: bytes) -> None:
    n = info["envelope_size"]
    if not verify_bytes(public, data[:n - SIGNATURE_SIZE], data[n - SIGNATURE_SIZE:n]):
        raise ValueError("unauthorized image signature")


def verify_image(data: bytes, public: bytes) -> dict:
    """Verify an exact standalone image and return its authenticated fields."""
    info = inspect_image(data)
    _verify_envelope(data, info, public)
    if hashlib.sha256(memoryview(data)[info["envelope_size"]:]).hexdigest() != info["payload_digest"]:
        raise ValueError("payload digest mismatch")
    return info


def _number(text: str) -> int:
    return int(text, 0)


def _address(text: str) -> int:
    return RELOCATABLE if text == "relocatable" else _number(text)


def pack_file(private: Path, source: Path, output: Path, **options) -> None:
    """Hash while copying; publish a complete signed file with one rename."""
    source, output = Path(source), Path(output)
    protected = (source, Path(private)) if private is not None else (source,)
    if any(output.resolve() == path.resolve() or
           (output.exists() and os.path.samefile(output, path)) for path in protected):
        raise ValueError("output must differ from the payload and signing key")
    maximum_payload = options.pop("maximum_payload", U32_MAX)
    extent = options.get("envelope_size", 512)
    if type(extent) is not int or not HEADER.size + SIGNATURE_SIZE <= extent <= MAX_ENVELOPE:
        raise ValueError("invalid UFI1 envelope size")
    temporary_file = tempfile.NamedTemporaryFile(dir=output.parent, prefix=f".{output.name}.",
                                                 delete=False)
    temporary = Path(temporary_file.name)
    try:
        with temporary_file as stream, source.open("rb") as payload:
            stream.seek(extent)
            hasher = hashlib.sha256()
            size = 0
            while block := payload.read(FILE_CHUNK):
                size += len(block)
                if size > min(U32_MAX, maximum_payload):
                    raise ValueError("payload exceeds UFI1 wire limit")
                hasher.update(block)
                stream.write(block)
            envelope = _make_envelope(private, size, hasher.digest(), **options)
            stream.seek(0)
            stream.write(envelope)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def inspect_stream(stream, public_for=None, *, limit=None, consume=None) -> dict:
    """Read one exact UFI1. A key lookup authenticates its envelope and payload.

    A consumer may stage bytes while reading. Publish them only after this
    function returns, since a digest mismatch can occur on the final chunk.
    """
    header = stream.read(HEADER.size)
    if len(header) != HEADER.size:
        raise ValueError("truncated UFI1 header")
    extent = struct.unpack_from("<I", header, 8)[0]
    if not HEADER.size + SIGNATURE_SIZE <= extent <= MAX_ENVELOPE:
        raise ValueError("invalid UFI1 envelope size")
    envelope = header + stream.read(extent - HEADER.size)
    info = _decode_envelope(envelope)
    remaining = info["payload_size"]
    if limit is not None and extent + remaining > limit:
        raise ValueError("UFI1 image exceeds the configured size limit")
    if public_for is not None:
        _verify_envelope(envelope, info, public_for(info["key_id"]))
    if consume is not None:
        consume(envelope)
    hasher = hashlib.sha256()
    while remaining:
        block = stream.read(min(remaining, FILE_CHUNK))
        if not block:
            raise ValueError("truncated UFI1 payload")
        if public_for is not None:
            hasher.update(block)
        if consume is not None:
            consume(block)
        remaining -= len(block)
    if stream.read(1):
        raise ValueError("trailing UFI1 data")
    if public_for is not None and hasher.hexdigest() != info["payload_digest"]:
        raise ValueError("payload digest mismatch")
    return info


def inspect_file(path: Path, public: bytes | None = None) -> dict:
    """Stream one exact image and, if a key is supplied, authenticate it."""
    lookup = None if public is None else lambda key_id: public
    with Path(path).open("rb") as stream:
        return inspect_stream(stream, lookup)


def tool_version() -> str:
    """Read the source SemVer or the version identity of the installed wheel."""
    root = Path(__file__).resolve().parent
    if (root / "pyproject.toml").is_file() and (root / "VERSION").is_file():
        return (root / "VERSION").read_text(encoding="ascii").strip()
    package = distribution("universal-boot-tools")
    for entry in package.files or ():
        if entry.as_posix().endswith("share/universal-boot-tools/VERSION"):
            return Path(package.locate_file(entry)).read_text(encoding="ascii").strip()
    raise ValueError("installed universal-boot-tools has no SemVer VERSION resource")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=tool_version())
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("keygen", help="create a local development signing key")
    key.add_argument("--private", type=Path, required=True)
    key.add_argument("--public", type=Path, required=True)
    pack = commands.add_parser("pack", help="sign and package a payload")
    pack.add_argument("--private", type=Path, required=True)
    pack.add_argument("--input", type=Path, required=True)
    pack.add_argument("--output", type=Path, required=True)
    for field in ["vendor", "product", "component", "key-id", "counter"]:
        pack.add_argument("--" + field, type=_number, required=True)
    pack.add_argument("--version", required=True)
    pack.add_argument("--link-address", type=_address, required=True)
    pack.add_argument("--envelope-size", type=_number, default=512)
    pack.add_argument("--hw-min", type=_number, default=0)
    pack.add_argument("--hw-max", type=_number, default=U32_MAX)
    pack.add_argument("--min-boot", default="0.0.0")
    pack.add_argument("--kind", choices=("app", "stage1"), default="app")
    inspect = commands.add_parser("inspect", help="describe an unverified image")
    inspect.add_argument("--input", type=Path, required=True)
    verify = commands.add_parser("verify", help="authenticate a complete image")
    verify.add_argument("--input", type=Path, required=True)
    verify.add_argument("--public", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "keygen":
            keygen(args.private, args.public)
        elif args.command == "pack":
            pack_file(args.private, args.input, args.output, vendor=args.vendor,
                                product=args.product, component=args.component,
                                key_id=args.key_id, version=args.version, counter=args.counter,
                                link_address=args.link_address, envelope_size=args.envelope_size,
                                hw_min=args.hw_min, hw_max=args.hw_max, min_boot=args.min_boot,
                                kind=1 if args.kind == "app" else 2)
        elif args.command == "inspect":
            print(json.dumps({"authenticated": False, **inspect_file(args.input)},
                             sort_keys=True))
        else:
            with args.public.open("rb") as keyfile:
                public = keyfile.read(66)
            info = inspect_file(args.input, public)
            print(json.dumps({"authenticated": True, **info}, sort_keys=True))
    except (OSError, ValueError) as error:
        parser.exit(2, f"uff-image: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
