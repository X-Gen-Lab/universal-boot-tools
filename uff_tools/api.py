"""Structured public API shared by interactive and automated callers."""

from dataclasses import asdict, dataclass
from hashlib import sha256, file_digest
import json
from pathlib import Path
import tempfile
import shutil
import os

import uff_image as image
import uff_release as release

from .formats import RELOCATABLE as RELOCATABLE, payload
from .signing import SignatureProvider as SignatureProvider

parse_semver = image.parse_semver
generate_development_key = image.keygen


@dataclass(frozen=True)
class ImageRequest:
    vendor: int
    product: int
    component: int
    key_id: int
    version: str
    counter: int
    link_address: int
    hw_min: int = 0
    hw_max: int = 0xFFFFFFFF
    envelope_size: int = 512
    min_boot: str = "0.0.0"
    kind: int = 1


def validate_signing_input(source, signing_key):
    """Reject a local signing credential used as firmware, including copies."""
    source, key = Path(source), Path(signing_key)
    if source.stat().st_size == key.stat().st_size:
        with source.open("rb") as firmware, key.open("rb") as credential:
            if file_digest(firmware, "sha256").digest() == file_digest(credential, "sha256").digest():
                raise ValueError("PRIVATE_INPUT")


def build_image(source, output, signing_key, request: ImageRequest, *, capacity=64 << 20):
    source, output = Path(source), Path(output)
    if output.resolve() == source.resolve() or (output.exists() and os.path.samefile(source, output)):
        raise ValueError("OUTPUT_OVERLAP")
    key = Path(signing_key)
    if output.resolve() == key.resolve() or (output.exists() and output.samefile(key)):
        raise ValueError("OUTPUT_OVERLAP")
    validate_signing_input(source, key)
    with payload(source, request.link_address, capacity) as binary:
        image.pack_file(Path(signing_key), binary, output, maximum_payload=capacity, **asdict(request))
    return inspect_image(output)


def build_traced_image(source, output, signing_key, request, *, capacity):
    """Publish a UFI and return the exact input, parameters, signer ID and output digests."""
    source, output, key = Path(source), Path(output), Path(signing_key)
    for protected in (source, key):
        if output.resolve() == protected.resolve() or (output.exists() and output.samefile(protected)):
            raise ValueError("OUTPUT_OVERLAP")
    parameters = {"image": asdict(request), "capacity": capacity}
    encoded = json.dumps(parameters, sort_keys=True, separators=(",", ":")).encode()
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        private = Path(folder)
        snapshot = private / ("input" + source.suffix)
        shutil.copyfile(source, snapshot)
        result = private / "signed.ufi"
        manifest = build_image(snapshot, result, key, request, capacity=capacity)
        with snapshot.open("rb") as raw, result.open("rb") as signed:
            receipt = dict(schema=1, source_digest=file_digest(raw, "sha256").hexdigest(),
                           artifact_digest=file_digest(signed, "sha256").hexdigest(),
                           manifest_digest=manifest["manifest_digest"], tools_version=image.tool_version(),
                           signing_key_id=request.key_id, parameters=parameters,
                           parameters_digest=sha256(encoded).hexdigest())
        os.replace(result, output)
    return receipt


def inspect_image(path):
    return image.inspect_file(Path(path))


def verify_image(path, public_key: bytes):
    if len(public_key) != 65 or public_key[0] != 4:
        raise ValueError("PUBLIC_KEY")
    return image.inspect_file(Path(path), public_key)


def build_release(spec, policy, key_id, private_key, output):
    deployment = release.Deployment.load(policy)
    release.build(Path(spec), deployment, key_id, Path(private_key), Path(output))
    return verify_release(output, policy)


def verify_release(path, policy):
    bundle = release.verify(Path(path), release.Deployment.load(policy))
    return dict(order=bundle.order, manifest=bundle.manifest, manifest_digest=bundle.digest)


def authorize_image(path, policy, target):
    deployment = release.Deployment.load(policy)
    selected = deployment.targets.get(target)
    if selected is None:
        raise ValueError("TARGET")
    with Path(path).open("rb") as stream:
        fields = image.inspect_stream(stream, lambda key: deployment.key(selected["keys"], key))
    if fields["kind"] != 1 or any(fields[k] != selected[k] for k in release.IDENTITY):
        raise ValueError("TARGET")
    return fields


def board_profile(path):
    """Validate geometry with the pinned Core compiler and its audited device facts."""
    import runpy

    data = Path(__file__).parent / "board_data"
    compiler = runpy.run_path(str(data / "tools/config/board_config.py"))
    board = compiler["read_toml"](path)
    device = board.get("device")
    if device not in compiler["BOARD_DEVICE"].values():
        raise ValueError("TARGET")
    facts = compiler["read_toml"](compiler["DEVICES"] / (device + ".toml"))
    return compiler["validate"](board, facts)


def reference_boards():
    return sorted((Path(__file__).parent / "board_data/boards").glob("*/*.toml"))


def build_with_provider(
    source, output, signer: SignatureProvider, public: bytes, request: ImageRequest, *, capacity=64 << 20
):
    """Publish only after verifying the returned signature against the supplied public key."""
    import tempfile

    source, output = Path(source), Path(output)
    if output.resolve() == source.resolve() or (output.exists() and os.path.samefile(source, output)):
        raise ValueError("OUTPUT_OVERLAP")
    with tempfile.TemporaryDirectory(dir=output.parent) as stage:
        temp = Path(stage) / "signed.ufi"
        with payload(source, request.link_address, capacity) as binary:
            image.pack_file(None, binary, temp, signer=signer, maximum_payload=capacity, **asdict(request))
        info = verify_image(temp, public)
        os.replace(temp, output)
        return info
