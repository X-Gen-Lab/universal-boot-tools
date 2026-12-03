"""Bounded reversible transforms for signed release members, outside UFI1."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import zlib


DEFAULTS = {"delta": "none", "compression": "none", "encryption": "none"}
ALGORITHMS = {"delta": {"none", "xor-v1"}, "compression": {"none", "zlib"},
              "encryption": {"none", "aes-256-gcm"}}
HEX256 = re.compile(r"[0-9a-f]{64}")
DOMAIN = b"UFF release member codecs v1\x00"


def _options(data: dict, encoded: bool) -> dict:
    if not isinstance(data, dict):
        raise ValueError("codec descriptor must be an object")
    opts = {k: data.get(k, default) for k, default in DEFAULTS.items()}
    fields = set(DEFAULTS)
    for key, value in opts.items():
        if not isinstance(value, str) or value not in ALGORITHMS[key]:
            raise ValueError(f"unsupported {key} algorithm")
    if encoded:
        fields.update(("version", "decoded_size", "decoded_sha256"))
    for alg, ident in (("delta", "base_id"), ("encryption", "key_id")):
        if opts[alg] != "none":
            name = data.get(ident)
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}", name):
                raise ValueError(f"invalid {ident}")
            opts[ident] = name
            fields.add(ident)
    if encoded and opts["delta"] != "none":
        fields.add("base_sha256")
    if encoded and opts["encryption"] != "none":
        fields.add("nonce")
    if set(data) - fields or (encoded and set(data) != fields):
        raise ValueError("unexpected or missing codec fields")
    return opts


def _size(value: int, limit: int) -> None:
    if type(limit) is not int or type(value) is not int or not 0 <= value <= limit < 1 << 32:
        raise ValueError("release member exceeds local size policy")


def _lookup(context: dict | None, kind: str, name: str) -> bytes:
    table = context.get(kind, {}) if isinstance(context, dict) else {}
    value = table.get(name) if isinstance(table, dict) else None
    if not isinstance(value, bytes) or not value:
        raise ValueError(f"missing locally authorized {kind} entry {name!r}")
    return value


def _cipher(context: dict | None, name: str):
    key = _lookup(context, "keys", name)
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte local key")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as error:
        raise ValueError("AES-256-GCM requires the cryptography package") from error
    return AESGCM(key)


def _xor(data: bytes, base: bytes) -> bytes:
    # xor-v1 aligns byte offsets; bytes beyond the baseline use a zero mask.
    transformed = bytearray(data)
    for i in range(min(len(data), len(base))):
        transformed[i] ^= base[i]
    return bytes(transformed)


def _aad(descriptor: dict) -> bytes:
    return DOMAIN + json.dumps(descriptor, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False).encode("ascii")


def encoding_descriptor(spec: dict, size: int, digest: str) -> dict:
    """Bind the normalized encoding options to a measured UFI1 length and digest."""
    return dict(_options(spec, encoded=False), version=1, decoded_size=size, decoded_sha256=digest)


def encode(data: bytes, spec: dict, context: dict | None, expected_limit: int) -> tuple[bytes, dict]:
    """Transform one complete UFI1 using explicitly provided local keys and bases."""
    _size(len(data), expected_limit)
    d = encoding_descriptor(spec, len(data), hashlib.sha256(data).hexdigest())
    wire = data
    if d["delta"] == "xor-v1":
        base = _lookup(context, "bases", d["base_id"])
        _size(len(base), expected_limit)
        d["base_sha256"] = hashlib.sha256(base).hexdigest()
        wire = _xor(wire, base)
    if d["compression"] == "zlib":
        wire = zlib.compress(wire, level=9)
    if d["encryption"] == "aes-256-gcm":
        nonce = secrets.token_bytes(12)
        d["nonce"] = nonce.hex()
        wire = _cipher(context, d["key_id"]).encrypt(nonce, wire, _aad(d))
    return wire, d


def decode(wire: bytes, descriptor: dict, context: dict | None, max_output: int) -> bytes:
    """Restore an authenticated descriptor under an independent local size cap."""
    opts = _options(descriptor, encoded=True)
    n = descriptor["decoded_size"]
    _size(n, max_output)
    # zlib's compressBound is below this cap; allow the 16-byte GCM tag.
    if len(wire) > n + n // 256 + 96:
        raise ValueError("encoded member exceeds supported transform overhead")
    if type(descriptor["version"]) is not int or descriptor["version"] != 1:
        raise ValueError("unsupported codec version")
    digest = descriptor["decoded_sha256"]
    if not isinstance(digest, str) or not HEX256.fullmatch(digest):
        raise ValueError("invalid restored digest")
    data = wire
    if opts["encryption"] == "aes-256-gcm":
        nonce = descriptor["nonce"]
        if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{24}", nonce):
            raise ValueError("invalid GCM nonce")
        cipher = _cipher(context, opts["key_id"])
        from cryptography.exceptions import InvalidTag
        try:
            data = cipher.decrypt(bytes.fromhex(nonce), data, _aad(descriptor))
        except InvalidTag as error:
            raise ValueError("member AEAD authentication failed") from error
    if opts["compression"] == "zlib":
        decoder = zlib.decompressobj()
        try:
            data = decoder.decompress(data, n + 1)
        except zlib.error as error:
            raise ValueError("invalid zlib data") from error
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError("incomplete or oversized zlib member")
    if len(data) != n:
        raise ValueError("restored member length mismatch")
    if opts["delta"] == "xor-v1":
        base = _lookup(context, "bases", opts["base_id"])
        _size(len(base), max_output)
        expected = descriptor["base_sha256"]
        if not isinstance(expected, str) or not HEX256.fullmatch(expected):
            raise ValueError("invalid baseline digest")
        if hashlib.sha256(base).hexdigest() != expected:
            raise ValueError("wrong baseline for delta")
        data = _xor(data, base)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("restored member digest mismatch")
    return data
