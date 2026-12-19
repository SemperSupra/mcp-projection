"""Check downloaded public wheel hashes against PyPI release metadata."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request


def verify(wheel):
    name, version, *_ = wheel.name.split("-")
    url = ("https://pypi.org/pypi/" + urllib.parse.quote(name, safe="") + "/"
           + urllib.parse.quote(version, safe="") + "/json")
    with urllib.request.urlopen(url, timeout=20) as response:
        metadata = json.load(response)
    matching = [item for item in metadata["urls"] if item["filename"] == wheel.name]
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if len(matching) != 1 or matching[0]["digests"]["sha256"] != digest:
        raise ValueError("PyPI metadata mismatch: " + wheel.name)
    return wheel.name


def main():
    wheels = sorted(Path(sys.argv[1]).glob("*.whl"))
    if len(wheels) != 29:
        raise SystemExit("Expected 29 wheels")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        verified = list(pool.map(verify, wheels))
    print("PyPI metadata hashes matched:", len(verified))


if __name__ == "__main__":
    main()
