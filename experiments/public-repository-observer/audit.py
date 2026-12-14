"""Verify no native job credential occurs in owned artifacts. Never print it."""
import gzip, pathlib, sys
out, token_path = map(pathlib.Path, sys.argv[1:])
token = token_path.read_bytes()
assert 20 <= len(token) <= 1024
for p in out.iterdir():
    if not p.is_file() or p.is_symlink():
        raise SystemExit("unexpected artifact shape")
    b = p.read_bytes()
    if token in b or (p.suffix == ".gz" and token in gzip.decompress(b)):
        raise SystemExit("credential material in artifact")
print("ARTIFACT_CREDENTIAL_SCAN=PASS")
