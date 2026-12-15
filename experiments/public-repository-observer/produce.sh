#!/usr/bin/env bash
set -euo pipefail
set +x
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly
out="$RUNNER_TEMP/public-observer-product"
mkdir -p "$out"
name=public-repository-observer
tag=localhost/public-repository-observer:0.1
secret=public_observer_api
token_file="$RUNNER_TEMP/public-observer-runtime-token"
safe_marker="$RUNNER_TEMP/public-observer-artifacts-safe"
started_marker="$RUNNER_TEMP/public-observer-runtime-started"
cleanup(){
  podman logs "$name" > "$out/container.log" 2>&1 || true
  podman rm -f "$name" >/dev/null 2>&1 || true
  podman image rm "$tag" >/dev/null 2>&1 || true
  podman secret rm "$secret" >/dev/null 2>&1 || true
  if podman container exists "$name" || podman image exists "$tag" || podman secret inspect "$secret" >/dev/null 2>&1; then
    echo "RETIREMENT=FAIL" >&2; return 1
  fi
  echo "OWNED_FIXTURE_RETIREMENT=PASS"
}
finalize(){
  rc=$?
  trap - EXIT
  set +e
  cleanup || rc=1
  if test -f "$token_file"; then
    if python3 audit.py "$out" "$token_file"; then
      touch "$safe_marker" || rc=1
    else
      # Exact newly owned artifact directory only; do not upload credential material.
      find "$out" -maxdepth 1 -type f -delete
      printf 'ARTIFACT_CREDENTIAL_SCAN=FAIL\n' > "$out/security-receipt.txt"
      rc=1
    fi
    rm -f -- "$token_file" || rc=1
  elif ! test -e "$started_marker"; then
    touch "$safe_marker" || rc=1
  fi
  if test -e "$token_file"; then echo "TOKEN_FILE_RETIREMENT=FAIL"; rc=1; else echo "TOKEN_FILE_RETIREMENT=PASS"; fi
  if test "$rc" -ne 0 && test -f "$out/container.log"; then
    grep -E 'PUBLIC_GET_(OK|FAILED) |NATIVE_JOB_CREDENTIAL_MOUNT=' "$out/container.log" || true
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
case "${1:-}" in
 build)
   test ! -v PUBLIC_JOB_TOKEN
   test ! -e "$token_file"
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
   (cd "$out" && sha256sum repo-observer repo-observer.oci.tar.gz > BUILD_SHA256SUMS)
   echo "IMAGE_ARCHIVED_BEFORE_JOB_CREDENTIAL=PASS"
   trap - EXIT
   ;;
 run)
   (cd "$out" && sha256sum -c BUILD_SHA256SUMS)
   id="$(podman image inspect --format '{{.Id}}' "$tag")"
   test -n "${PUBLIC_JOB_TOKEN:-}"
   test ! -e "$token_file"
   touch "$started_marker"
   rm -f -- "$safe_marker"
   umask 077
   printf '%s' "$PUBLIC_JOB_TOKEN" > "$token_file"
   unset PUBLIC_JOB_TOKEN
   chmod 0400 "$token_file"
   podman secret create "$secret" "$token_file" >/dev/null
   echo "NATIVE_JOB_CREDENTIAL_CREATED=PASS"
podman run -d --name "$name" --secret "$secret,type=mount,uid=10001,gid=10001,mode=0400" -e PUBLIC_OBSERVER_JOB_AUTH=1 --http-proxy=false --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64 --memory=256m -p 127.0.0.1:18080:8080 "$tag"
test "$(podman inspect --format '{{.Image}}' "$name")" = "$id"
for n in $(seq 1 30); do
  if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:18080/healthz >/dev/null; then break; fi
  sleep 1
done
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:18080/healthz | grep -qx alive
"$out/repo-observer" collect > "$out/observations.json"
podman logs "$name" > "$out/container.log" 2>&1
test "$(grep -c 'PUBLIC_GET_OK ' "$out/container.log")" = 3
python3 render.py "$out" "$token_file"
if command -v google-chrome >/dev/null; then
  (cd "$out" && timeout 30s google-chrome --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run --window-size=1280,900 --screenshot="$out/preview.png" "file://$out/index.html" >/dev/null 2>&1)
  test -s "$out/preview.png"
  echo "BROWSER_SCREENSHOT=PASS"
else
  echo "BROWSER_SCREENSHOT=UNAVAILABLE"
fi
du -h "$out/repo-observer" "$out/repo-observer.oci.tar.gz"
(cd "$out" && sha256sum -c BUILD_SHA256SUMS)
echo "NATIVE_PUBLIC_PRODUCT=PASS"
   ;;
 *) exit 2 ;;
esac
