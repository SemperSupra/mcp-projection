"""Build and smoke-test a public synthetic controller bundle."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    seed = {
        "schema": "g1-go-belt-controller/v1", "generation": 1,
        "belts": {
            "reader": {"version": 1, "tools": ["demo.status"]},
            "operator": {"version": 1, "tools": ["demo.other"]},
            "admin": {"version": 1, "tools": ["demo.admin"]},
        },
        "principals": {
            "alice": {"selected": "reader", "revoked": False, "grants": ["demo.status"]},
            "bob": {"selected": "admin", "revoked": False, "grants": ["demo.admin"]},
        },
    }
    binary = args.binary.read_bytes()
    manifest = {
        "schema": "public-toolbelt-bundle/v1", "source_commit": args.source,
        "architecture": arch, "binary_sha256": hashlib.sha256(binary).hexdigest(),
        "scope": "synthetic-local-evaluation",
    }
    entries = {
        "beltctl": (binary, 0o755),
        "seed.json": ((json.dumps(seed, sort_keys=True) + "\n").encode(), 0o644),
        "manifest.json": ((json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o644),
        "README.md": (Path(__file__).with_name("README.md").read_bytes(), 0o644),
    }
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output / ("toolbelt-synthetic-linux-" + arch + ".tar.gz")
    with archive.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            for name, (data, mode) in sorted(entries.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), mode, 0
                tar.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + ".sha256").write_text(digest + "  " + archive.name + "\n")
    # Read only the fixed expected members into an isolated directory.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with tarfile.open(archive, "r:gz") as tar:
            assert set(tar.getnames()) == set(entries)
            for name, (_, mode) in entries.items():
                target = root / name
                target.write_bytes(tar.extractfile(name).read())
                target.chmod(mode)
        def run(op, *extra):
            result = subprocess.run([str(root / "beltctl"), op, "-state", str(root / "state.json"), *extra],
                                    capture_output=True, text=True, timeout=15, check=True)
            return json.loads(result.stdout)
        assert run("init", "-seed", str(root / "seed.json"))["status"] == "INITIALIZED"
        assert run("allow", "-principal", "alice", "-tool", "demo.status")["allowed"] is True
        assert run("select", "-principal", "alice", "-belt", "operator", "-expected", "1")["status"] == "COMMITTED"
        assert run("read")["state"]["principals"]["alice"]["selected"] == "operator"
        assert run("allow", "-principal", "alice", "-tool", "demo.status")["allowed"] is False
    print("Bundle verified", archive.name, digest)


if __name__ == "__main__":
    main()
