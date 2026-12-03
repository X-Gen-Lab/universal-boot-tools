#!/usr/bin/env python3
"""Measure the ordinary UFR1 builder and cross-verify two versions on Linux."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


IMAGE_BYTES = 4 * 1024 * 1024
COUNTS = (2, 8)
GROWTH_BUDGET_KIB = 8192


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fixtures(directory, baseline):
    # The same files, including the ephemeral signatures, go to both builders.
    sys.path.insert(0, str(baseline))
    from uff_image import keygen, pack_file

    keygen(directory / "test.pem", directory / "test.pub")
    payload = directory / "payload.bin"
    with payload.open("wb") as stream:
        stream.truncate(IMAGE_BYTES - 512)
    keyring = {"1": {"public": "test.pub", "revoked": False}}
    site = {"fleet": "benchmark", "release_keys": keyring, "targets": {}}
    components, inputs = [], []
    for number in range(1, max(COUNTS) + 1):
        name = f"member-{number}"
        image = directory / f"{name}.ufi"
        pack_file(directory / "test.pem", payload, image, vendor=1, product=2,
                  component=number, key_id=1, counter=1, version="1.0.0",
                  link_address=0xffffffffffffffff)
        site["targets"][name] = {"vendor_id": 1, "product_id": 2,
                                 "component_id": number, "keys": keyring}
        components.append({"name": name, "image": image.name, "requires": {}})
        inputs.append({"name": name, "bytes": image.stat().st_size, "sha256": digest(image)})
        if number in COUNTS:
            spec = {"fleet": "benchmark", "sequence": 1, "version": "1.0.0",
                    "components": components}
            (directory / f"spec-{number}.json").write_text(json.dumps(spec), encoding="utf-8")
    (directory / "site.json").write_text(json.dumps(site), encoding="utf-8")
    return inputs


def worker(operation, root, directory, count, package):
    import resource

    sys.path.insert(0, root)
    from uff_image import tool_version
    from uff_release import Deployment, build, verify

    directory = Path(directory)
    site = Deployment.load(directory / "site.json")
    if operation == "build":
        build(directory / f"spec-{count}.json", site, 1, directory / "test.pem", package)
        result = {"version": tool_version(), "peak_rss_kib":
                  resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    else:
        bundle = verify(package, site)
        result = {"signed_manifest_sha256": bundle.digest, "images":
                  {name: hashlib.sha256(data).hexdigest() for name, data in bundle.images.items()}}
    print(json.dumps(result))


def run(operation, root, directory, count, package):
    proc = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--worker",
                           operation, str(root), str(directory), str(count), str(package)],
                          check=True, stdout=subprocess.PIPE, text=True)
    return json.loads(proc.stdout)


def benchmark(baseline, candidate):
    if sys.platform != "linux":
        raise ValueError("the RSS qualification budget is defined for Linux")
    roots = {"baseline": baseline, "candidate": candidate}
    report = {"schema": 1, "python": platform.python_version(), "platform": platform.platform(),
              "openssl": subprocess.check_output(["openssl", "version"], text=True).strip(),
              "component_bytes": IMAGE_BYTES, "counts": list(COUNTS),
              "modules_sha256": {role: {module: digest(root / (module + ".py"))
                                        for module in ("uff_image", "uff_release", "uff_codec")}
                                 for role, root in roots.items()}, "runs": []}
    peak = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        report["inputs"] = fixtures(directory, baseline)
        for count in COUNTS:
            expected = {row["name"]: row["sha256"] for row in report["inputs"][:count]}
            manifests = []
            for role, root in roots.items():
                package = directory / f"{role}.ufr"
                measured = run("build", root, directory, count, package)
                other = "candidate" if role == "baseline" else "baseline"
                verified = run("verify", roots[other], directory, count, package)
                if verified["images"] != expected:
                    raise ValueError(f"{other} verification returned different signed images")
                peak[role, count] = measured["peak_rss_kib"]
                manifests.append(verified["signed_manifest_sha256"])
                report["runs"].append({**measured, "implementation": role, "components": count,
                                       "package_bytes": package.stat().st_size, "verified_by": other,
                                       "signed_manifest_sha256": verified["signed_manifest_sha256"]})
                package.unlink()
            if manifests[0] != manifests[1]:
                raise ValueError("builders produced different signed release manifests")
    growth = {role: peak[role, max(COUNTS)] - peak[role, min(COUNTS)] for role in roots}
    report.update(growth_kib=growth, candidate_growth_budget_kib=GROWTH_BUDGET_KIB,
                  passed=growth["candidate"] <= GROWTH_BUDGET_KIB)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-root", type=Path, required=True)
    parser.add_argument("--candidate-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = benchmark(args.baseline_root.resolve(), args.candidate_root.resolve())
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(*sys.argv[2:])
    else:
        sys.exit(main())
