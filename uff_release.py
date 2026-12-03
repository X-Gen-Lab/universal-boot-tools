#!/usr/bin/env python3
"""Build and verify signed multi-component UFR1 release packages."""

import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import operator
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
from dataclasses import dataclass

from uff_codec import DEFAULTS, decode, encode, encoding_descriptor
from uff_image import FILE_CHUNK, inspect_stream, parse_semver, sign_bytes, tool_version, verify_bytes

MAGIC = b"UFR1"
PREFIX = struct.Struct("<4sII")
DOMAIN = b"Universal Boot release v1\0"
SIGNATURE_SIZE = 64
MAX_MANIFEST = 65536
MAX_COMPONENTS = 64
MAX_IMAGE = 32 * 1024 * 1024
MAX_PAYLOAD = 128 * 1024 * 1024
NAME = re.compile(r"[a-z][a-z0-9-]{0,47}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
OPERATORS = {"==": operator.eq, ">=": operator.ge, "<=": operator.le,
             ">": operator.gt, "<": operator.lt}
IMAGE_FIELDS = ("vendor_id", "product_id", "component_id", "key_id", "version",
                "security_counter", "manifest_digest")
ROW_FIELDS = {"name", "requires", "size", "sha256", "wire_size", "wire_sha256",
              "encoding", *IMAGE_FIELDS}
IDENTITY = ("vendor_id", "product_id", "component_id")


class ReleaseError(ValueError):
    """The input or deployment policy cannot authorize this release."""


def object_fields(value, required, optional=()):
    if (not isinstance(value, dict) or not set(required) <= set(value)
            or set(value) - set(required) - set(optional)):
        raise ReleaseError(f"unexpected or missing fields; required {sorted(required)}")
    return value


def checked_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ReleaseError("expected a lowercase component or fleet identifier")
    return value


def unsigned(value, bits=32):
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ReleaseError(f"expected an unsigned {bits}-bit integer")
    return value


def semver(value):
    try:
        return parse_semver(value)
    except ValueError as error:
        raise ReleaseError(str(error)) from error


def check_dependency(version, expression):
    if not isinstance(expression, str) or not 0 < len(expression) <= 320:
        raise ReleaseError("invalid dependency expression length")
    actual = semver(version)
    result = True
    for clause in expression.split(","):
        matched = re.fullmatch(r"(==|>=|<=|>|<)([^,\s]+)", clause)
        if matched is None:
            raise ReleaseError(f"invalid dependency clause {clause!r}")
        result &= OPERATORS[matched[1]](actual, semver(matched[2]))
    return result


def order_components(rows):
    """Return a deterministic order. Every dependency must be in the release."""
    entries = {}
    for row in rows:
        name = checked_name(row["name"])
        if name in entries:
            raise ReleaseError(f"duplicate component {name}")
        entries[name] = row
    done, visiting, order = set(), set(), []

    def visit(name):
        if name in done:
            return
        if name in visiting:
            raise ReleaseError(f"dependency cycle at {name}")
        visiting.add(name)
        deps = entries[name]["requires"]
        if not isinstance(deps, dict) or len(deps) > MAX_COMPONENTS:
            raise ReleaseError("invalid dependency table")
        for dep in sorted(deps):
            if (checked_name(dep) not in entries
                    or not check_dependency(entries[dep]["version"], deps[dep])):
                raise ReleaseError(f"unsatisfied dependency {name} -> {dep}")
            visit(dep)
        visiting.remove(name)
        done.add(name)
        order.append(name)

    for name in sorted(entries):
        visit(name)
    return order


def canonical(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False, sort_keys=True).encode("ascii")


def decode_json(raw):
    def unique(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ReleaseError(f"duplicate JSON member {name}")
            result[name] = value
        return result

    def invalid_number(value):
        raise ReleaseError(f"invalid number {value}")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=invalid_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ReleaseError("invalid UTF-8 JSON") from error


def limited_read(path, limit):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ReleaseError(f"{path} exceeds the configured size limit")
    return data


@contextmanager
def _atomic_output(path):
    """Publish the staged contents on successful exit and sync the directory."""
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            yield output
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        temporary = None  # The source name belongs to the directory again.
        if os.name == "nt":
            return  # File data was flushed before replace; directory fsync is POSIX-only.
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def atomic_write(path, data):
    """Commit one host record on a local filesystem supporting rename and fsync."""
    with _atomic_output(path) as output:
        output.write(data)


@dataclass(frozen=True)
class Deployment:
    """Operator-owned files authorize keys, target identities and local drivers."""
    root: Path
    fleet: str
    release_keys: dict
    targets: dict
    interlock: list | None = None
    codecs: dict | None = None
    source: Path | None = None

    @classmethod
    def load(cls, path):
        path = Path(path)
        config = object_fields(decode_json(limited_read(path, MAX_MANIFEST)),
                               {"fleet", "release_keys", "targets"}, {"interlock", "codecs"})
        checked_name(config["fleet"])
        if not isinstance(config["targets"], dict):
            raise ReleaseError("deployment targets must be an object")
        for name, target in config["targets"].items():
            checked_name(name)
            object_fields(target, {*IDENTITY, "keys"}, {"connection"})
            for field in IDENTITY:
                unsigned(target[field])
        return cls(path.parent, config["fleet"], config["release_keys"],
                   config["targets"], config.get("interlock"), config.get("codecs"), path)

    def key(self, ring, key_id):
        unsigned(key_id)
        key = ring.get(str(key_id)) if isinstance(ring, dict) else None
        object_fields(key, {"public", "revoked"})
        if key["revoked"] is not False or not isinstance(key["public"], str):
            raise ReleaseError(f"unauthorized or revoked key {key_id}")
        point = limited_read(self.root / key["public"], 65)
        if len(point) != 65 or point[0] != 4:
            raise ReleaseError("expected a 65-byte SEC1 P-256 public key")
        return point
    def codec_context(self, options):
        if not isinstance(options, dict):
            raise ReleaseError("invalid member encoding")
        trusted = self.codecs if self.codecs is not None else {}
        object_fields(trusted, {}, {"keys", "bases"})
        context = {}
        for field, kind, limit in (("key_id", "keys", 32), ("base_id", "bases", MAX_IMAGE)):
            if field in options:
                name = options[field]
                table = trusted.get(kind)
                if not isinstance(name, str) or not isinstance(table, dict) or not isinstance(table.get(name), str):
                    raise ReleaseError(f"unconfigured codec {field}")
                context[kind] = {name: limited_read(self.root / table[name], limit)}
        return context



def _read_target_image(deployment, name, stream, *, limit=None, consume=None):
    target = deployment.targets.get(name)
    if target is None:
        raise ReleaseError(f"unprovisioned target {name}")
    try:
        fields = inspect_stream(stream, lambda key_id: deployment.key(target["keys"], key_id),
                                limit=limit, consume=consume)
    except ValueError as error:
        raise ReleaseError(f"{name}: {error}") from error
    if fields["kind"] != 1 or any(fields[key] != target[key] for key in IDENTITY):
        raise ReleaseError(f"wrong image kind or device identity for {name}")
    return fields


def target_image(deployment, name, data):
    return _read_target_image(deployment, name, io.BytesIO(data))


def validate_manifest(manifest, deployment):
    object_fields(manifest, {"fleet", "version", "sequence", "components"})
    if checked_name(manifest["fleet"]) != deployment.fleet:
        raise ReleaseError("release belongs to another fleet")
    semver(manifest["version"])
    if not unsigned(manifest["sequence"], 64):
        raise ReleaseError("release sequence must start at one")
    rows = manifest["components"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_COMPONENTS:
        raise ReleaseError("invalid component count")
    total, identities = 0, set()
    for row in rows:
        object_fields(row, ROW_FIELDS)
        name = checked_name(row["name"])
        target = deployment.targets.get(name)
        if target is None or any(row[x] != target[x] for x in IDENTITY):
            raise ReleaseError(f"target policy mismatch for {name}")
        for field in (*IDENTITY, "key_id", "security_counter"):
            unsigned(row[field])
        identity = tuple(row[field] for field in IDENTITY)
        if identity in identities:
            raise ReleaseError("duplicate device role identity")
        identities.add(identity)
        semver(row["version"])
        if not 0 < unsigned(row["size"]) <= MAX_IMAGE:
            raise ReleaseError("invalid image extent")
        total += row["size"]
        if total > MAX_PAYLOAD:
            raise ReleaseError("release payload exceeds limit")
        if not 0 < unsigned(row["wire_size"]) <= row["size"] + row["size"] // 256 + 96:
            raise ReleaseError("invalid encoded extent")
        if not isinstance(row["encoding"], dict) or row["encoding"].get("decoded_size") != row["size"]:
            raise ReleaseError("encoding and image length differ")
        for field in ("sha256", "manifest_digest", "wire_sha256"):
            if not isinstance(row[field], str) or not DIGEST.fullmatch(row[field]):
                raise ReleaseError(f"invalid {field}")
    return order_components(rows)


@dataclass(frozen=True)
class Bundle:
    manifest: dict
    images: dict
    fields: dict
    digest: str
    order: list


def _stage_member(image_path, item, deployment, spool, limit):
    name = checked_name(item["name"])
    options = item.get("encoding", {})
    context = deployment.codec_context(options)
    # Codecs accept a complete member. Plain UFI1 goes directly to the private spool.
    transformed = any(options.get(key, default) != default for key, default in DEFAULTS.items())
    sink = io.BytesIO() if transformed else spool
    image_hash = hashlib.sha256()

    def stage(block):
        sink.write(block)
        image_hash.update(block)

    with image_path.open("rb") as source:
        fields = _read_target_image(deployment, name, source, limit=limit, consume=stage)
    size = fields["envelope_size"] + fields["payload_size"]
    digest = image_hash.hexdigest()
    if transformed:
        wire, encoding = encode(sink.getvalue(), options, context, MAX_IMAGE)
        spool.write(wire)
        wire_size, wire_digest = len(wire), hashlib.sha256(wire).hexdigest()
    else:
        encoding = encoding_descriptor(options, size, digest)
        wire_size, wire_digest = size, digest
    row = {field: fields[field] for field in IMAGE_FIELDS}
    row.update(name=name, requires=item["requires"], size=size, sha256=digest, encoding=encoding,
               wire_size=wire_size, wire_sha256=wire_digest)
    return row


def build(spec_path, deployment, key_id, private_key, output):
    spec_path = Path(spec_path)
    spec = object_fields(decode_json(limited_read(spec_path, MAX_MANIFEST)),
                         {"fleet", "version", "sequence", "components"})
    public = deployment.key(deployment.release_keys, key_id)
    components = spec["components"]
    if not isinstance(components, list) or not 1 <= len(components) <= MAX_COMPONENTS:
        raise ReleaseError("invalid component count")
    inputs = [spec_path, Path(private_key)]
    if deployment.source:
        inputs.append(deployment.source)
    for ring in [deployment.release_keys, *(t["keys"] for t in deployment.targets.values())]:
        if isinstance(ring, dict):
            inputs.extend(deployment.root / key["public"] for key in ring.values()
                          if isinstance(key, dict) and isinstance(key.get("public"), str))
    if isinstance(deployment.codecs, dict):
        for table in deployment.codecs.values():
            if isinstance(table, dict):
                inputs.extend(deployment.root / value for value in table.values() if isinstance(value, str))
    rows, total = [], 0
    output = Path(output)
    with tempfile.TemporaryFile(dir=output.parent) as spool:
        for item in components:
            object_fields(item, {"name", "image", "requires"}, {"encoding"})
            if not isinstance(item["image"], str):
                raise ReleaseError("local image path must be a string")
            image_path = spec_path.parent / item["image"]
            inputs.append(image_path)
            row = _stage_member(image_path, item, deployment, spool, min(MAX_IMAGE, MAX_PAYLOAD - total))
            rows.append(row)
            total += row["size"]
        manifest = dict(spec, components=rows)
        validate_manifest(manifest, deployment)
        encoded = canonical(manifest)
        if len(encoded) > MAX_MANIFEST:
            raise ReleaseError("encoded manifest exceeds limit")
        prefix = PREFIX.pack(MAGIC, key_id, len(encoded))
        signed = DOMAIN + prefix + encoded
        signature = sign_bytes(Path(private_key), signed)
        if not verify_bytes(public, signed, signature):
            raise ReleaseError("private signing key does not match the authorized release key")
        if any(output.resolve() == source.resolve() or
               (output.exists() and source.exists() and os.path.samefile(output, source))
               for source in inputs):
            raise ReleaseError("release output overlaps a signing, policy, baseline or image input")
        spool.seek(0)
        with _atomic_output(output) as package:
            package.write(prefix + encoded + signature)
            shutil.copyfileobj(spool, package, FILE_CHUNK)


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ReleaseError("truncated release package")
    return data


def verify(path, deployment):
    with Path(path).open("rb") as stream:
        prefix = read_exact(stream, PREFIX.size)
        magic, key_id, length = PREFIX.unpack(prefix)
        if magic != MAGIC or not 1 <= length <= MAX_MANIFEST:
            raise ReleaseError("invalid release prefix or manifest length")
        public = deployment.key(deployment.release_keys, key_id)
        encoded = read_exact(stream, length)
        signature = read_exact(stream, SIGNATURE_SIZE)
        signed = DOMAIN + prefix + encoded
        if not verify_bytes(public, signed, signature):
            raise ReleaseError("unauthorized release signature")
        manifest = decode_json(encoded)
        if canonical(manifest) != encoded:
            raise ReleaseError("noncanonical signed manifest")
        order = validate_manifest(manifest, deployment)
        images, fields = {}, {}
        for row in manifest["components"]:
            name = row["name"]
            wire = read_exact(stream, row["wire_size"])
            if hashlib.sha256(wire).hexdigest() != row["wire_sha256"]:
                raise ReleaseError(f"encoded member digest mismatch for {name}")
            policy = deployment.codec_context(row["encoding"])
            data = decode(wire, row["encoding"], policy, MAX_IMAGE)
            if len(data) != row["size"]:
                raise ReleaseError("reconstructed image length mismatch")
            if hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise ReleaseError(f"release image digest mismatch for {name}")
            info = target_image(deployment, name, data)
            if any(info[key] != row[key] for key in IMAGE_FIELDS):
                raise ReleaseError(f"signed manifest and image disagree for {name}")
            images[name], fields[name] = data, info
        if stream.read(1):
            raise ReleaseError("unexpected trailing release bytes")
    return Bundle(manifest, images, fields, hashlib.sha256(signed).hexdigest(), order)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=tool_version())
    sub = parser.add_subparsers(dest="operation", required=True)
    make = sub.add_parser("build")
    make.add_argument("--spec", required=True, type=Path)
    make.add_argument("--key-id", required=True, type=int)
    make.add_argument("--private", required=True, type=Path)
    make.add_argument("--output", required=True, type=Path)
    check = sub.add_parser("verify")
    check.add_argument("package", type=Path)
    for command in sub.choices.values():
        command.add_argument("--deployment", required=True, type=Path)
    args = parser.parse_args()
    try:
        site = Deployment.load(args.deployment)
        if args.operation == "build":
            build(args.spec, site, args.key_id, args.private, args.output)
        else:
            bundle = verify(args.package, site)
            print(json.dumps(bundle.manifest, indent=2, sort_keys=True))
    except (OSError, ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
