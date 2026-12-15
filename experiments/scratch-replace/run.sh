#!/usr/bin/env bash
# PUBLIC SYNTHETIC rootless lifecycle; no private source, secrets, or listener.
set -euo pipefail
cd "$(dirname "$0")"
arch="$(uname -m)"
podman --version
go version
mkdir -p bin
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/fixture ./main.go
file bin/fixture
image="localhost/public-scratch-probe:v1"
podman build --format oci -t "$image" -f Containerfile .
volume="public-scratch-probe-$(printenv GITHUB_RUN_ID || echo local)-$(printenv GITHUB_RUN_ATTEMPT || echo 1)-$arch"
cleanup(){
  podman rm -f public-scratch-first public-scratch-second >/dev/null 2>&1 || true
  podman volume rm --force "$volume" >/dev/null 2>&1 || true
  podman rmi "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
podman volume create "$volume" >/dev/null
run_container(){
  podman run --network none --read-only --cap-drop all --security-opt no-new-privileges --pids-limit 32 --memory 128m --user 10001:10001 -v "$volume:/state:U" "$@"
}
run_container --name public-scratch-first "$image" initialize > bin/first.json
podman inspect --format '{{.Id}}' public-scratch-first > bin/first.cid
podman rm public-scratch-first >/dev/null
# Evidence of full container retirement before restoration of same volume.
if podman inspect public-scratch-first >/dev/null 2>&1; then
  echo "FIRST_CONTAINER_NOT_RETIRED" >&2
  exit 7
fi
run_container --name public-scratch-second "$image" verify > bin/second.json
podman inspect --format '{{.Id}}' public-scratch-second > bin/second.cid
podman rm public-scratch-second >/dev/null
python3 - <<'PY'
import json
from pathlib import Path
a=json.loads(Path("bin/first.json").read_text())
b=json.loads(Path("bin/second.json").read_text())
assert a["phase"]=="initialize" and b["phase"]=="verify",(a,b)
assert a["uid"]==b["uid"]==10001,(a,b)
assert a["gid"]==b["gid"]==10001,(a,b)
assert a["digest"]==b["digest"] and len(a["digest"])==64,(a,b)
assert a["root_write_denied"] and b["root_write_denied"],(a,b)
c1=Path("bin/first.cid").read_text().strip()
c2=Path("bin/second.cid").read_text().strip()
assert c1 and c2 and c1!=c2,(c1,c2)
print("SCRATCH_STATE_REPLACEMENT=PASS")
print("state_digest="+a["digest"])
print("distinct_containers=true")
PY
