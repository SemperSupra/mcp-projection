#!/usr/bin/env python3
"""Deterministic public synthetic bytes for a bounded connector custody test."""
import argparse
import hashlib
import json
import os
from pathlib import Path

SIZES = (65536, 1048576, 8388608)
DOMAIN = b"mcp-projection/public-synthetic-custody/v1/"


def payload(size):
    if size not in SIZES:
        raise ValueError("unapproved fixture size")
    return hashlib.shake_256(DOMAIN + str(size).encode("ascii")).digest(size)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bytes", type=int, choices=SIZES, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    a.output.mkdir(parents=False, exist_ok=False)
    data = payload(a.bytes)
    (a.output / "payload.bin").write_bytes(data)
    manifest = {
        "schema": "synthetic-connector-size-ladder/1",
        "generator": "SHAKE256(domain || ASCII decimal size)",
        "domain": DOMAIN.decode("ascii"),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "source_sha": os.environ.get("GITHUB_SHA"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "synthetic": True,
    }
    (a.output / "manifest.json").write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(manifest, sort_keys=True))


if __name__ == "__main__":
    main()
