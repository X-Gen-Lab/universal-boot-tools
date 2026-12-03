"""Build from a reusable JSON request with the same API as the Studio wizard."""

import argparse
import json
from pathlib import Path
from .api import ImageRequest, build_image


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("request", "input", "output", "private"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--capacity", type=lambda text: int(text, 0), default=64 << 20)
    args = parser.parse_args(argv)
    try:
        options = json.loads(args.request.read_text(encoding="utf-8"))
        result = build_image(
            args.input, args.output, args.private, ImageRequest(**options), capacity=args.capacity
        )
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, str(exc) + "\n")
    print(json.dumps(result, sort_keys=True))
