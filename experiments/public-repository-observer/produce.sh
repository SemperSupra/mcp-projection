#!/usr/bin/env bash
set -euo pipefail
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly
out="$RUNNER_TEMP/public-observer-product"
mkdir -p "$out"
name=public-repository-observer
tag=localhost/public-repository-observer:0.1
cleanup(){
  podman logs "$name" > "$out/container.log" 2>&1 || true
  podman rm -f "$name" >/dev/null 2>&1 || true
  podman image rm "$tag" >/dev/null 2>&1 || true
  if podman container exists "$name"; then echo "RETIREMENT=FAIL" >&2; return 1; fi
  if podman image exists "$tag"; then echo "RETIREMENT=FAIL" >&2; return 1; fi
  echo "OWNED_FIXTURE_RETIREMENT=PASS"
}
finalize(){
  rc=$?
  trap - EXIT
  set +e
  cleanup || rc=1
  if test "$rc" -ne 0 && test -f "$out/container.log"; then
    cat "$out/container.log"
  fi
  (
    cd "$out" || exit 1
    find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | LC_ALL=C sort | xargs -r sha256sum > SHA256SUMS
    sha256sum -c SHA256SUMS
  ) || rc=1
  exit "$rc"
}
trap finalize EXIT
test "$(git rev-parse HEAD)" = "$EXPECTED_HEAD"
printf 'source=%s\narchitecture=%s\nrunner=%s\n' "$EXPECTED_HEAD" "$(uname -m)" "$RUNNER_CLASS" > "$out/provenance.txt"
go version | tee -a "$out/provenance.txt"
podman --version | tee -a "$out/provenance.txt"
go mod download
go mod verify
go test -race -count=1 -timeout=90s ./... | tee "$out/unit-tests.txt"
go vet ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/repo-observer" .
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$RUNNER_TEMP/second-observer" .
cmp "$out/repo-observer" "$RUNNER_TEMP/second-observer"
echo "REPEAT_BINARY_BUILD=PASS"
go version -m "$out/repo-observer" > "$out/dependencies.txt"
file "$out/repo-observer" | tee -a "$out/provenance.txt"
ctx="$RUNNER_TEMP/public-observer-build"
mkdir -p "$ctx"
cp "$out/repo-observer" "$ctx/"
cp /etc/ssl/certs/ca-certificates.crt "$ctx/"
cat > "$ctx/Containerfile" <<'EOF'
FROM scratch
COPY repo-observer /repo-observer
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/repo-observer"]
CMD ["serve"]
EOF
podman build --network=none --pull=never --format oci -t "$tag" "$ctx"
id="$(podman image inspect --format '{{.Id}}' "$tag")"
podman image inspect --format 'id={{.Id}} architecture={{.Architecture}} os={{.Os}} user={{.Config.User}} size={{.Size}}' "$tag" | tee "$out/image-metadata.txt"
test "$(podman image inspect --format '{{.Config.User}}' "$tag")" = 10001:10001
test "$(podman image inspect --format '{{.Architecture}}' "$tag")" = "$(go env GOARCH)"
podman save --format oci-archive -o "$RUNNER_TEMP/public-observer.oci.tar" "$tag"
podman image rm "$tag"
podman load -i "$RUNNER_TEMP/public-observer.oci.tar"
test "$(podman image inspect --format '{{.Id}}' "$tag")" = "$id"
echo "OCI_EXPORT_IMPORT=PASS"
gzip -n -c "$RUNNER_TEMP/public-observer.oci.tar" > "$out/repo-observer.oci.tar.gz"
podman run -d --name "$name" --http-proxy=false --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64 --memory=256m -p 127.0.0.1:18080:8080 "$tag"
test "$(podman inspect --format '{{.Image}}' "$name")" = "$id"
for n in $(seq 1 30); do
  if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:18080/healthz >/dev/null; then break; fi
  sleep 1
done
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:18080/healthz | grep -qx alive
"$out/repo-observer" collect > "$out/observations.json"
podman logs "$name" > "$out/container.log" 2>&1
test "$(grep -c 'PUBLIC_GET_OK ' "$out/container.log")" = 3
python3 render.py "$out"
if command -v google-chrome >/dev/null; then
  (cd "$out" && timeout 30s google-chrome --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --window-size=1280,900 --screenshot="$out/preview.png" "file://$out/index.html" >/dev/null 2>&1)
  test -s "$out/preview.png"
  echo "BROWSER_SCREENSHOT=PASS"
else
  echo "BROWSER_SCREENSHOT=UNAVAILABLE"
fi
du -h "$out/repo-observer" "$out/repo-observer.oci.tar.gz"
echo "NATIVE_PUBLIC_PRODUCT=PASS"
