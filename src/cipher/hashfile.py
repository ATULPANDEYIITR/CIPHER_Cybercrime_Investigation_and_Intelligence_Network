"""Calculate a streaming SHA-256 digest for a local evidence file."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def hash_file(path: Path) -> dict[str, int | str]:
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Not a regular file: {path}")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return {"file_name": path.name, "size_bytes": size, "sha256_digest": digest.hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser(description="Calculate a local file's SHA-256 digest")
    parser.add_argument("path", type=Path, help="Path to the evidence file")
    args = parser.parse_args()
    try:
        result = hash_file(args.path)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
