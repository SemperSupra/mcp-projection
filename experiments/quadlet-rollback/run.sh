#!/usr/bin/env bash
# Original public-synthetic qualification; use only a disposable hosted CI runner.
set -euo pipefail
export GOTOOLCHAIN=local
test "$GITHUB_ACTIONS" = true
[[ $GITHUB_RUN_ID =~ ^[0-9]+$ && $GITHUB_RUN_ATTEMPT =~ ^[0-9]+$ ]]
test "$(id -u)" != 0
systemctl --user show --property=Version >/dev/null
podman --version
test "$(podman info --format '{{.Host.Security.Rootless}}')" = true
suffix="$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
name="public-rollback-$suffix"
unit="$name.service"
volume="$name-state"
good="localhost/$name:good"
bad="localhost/$name:bad"
channel="localhost/$name:channel"
unit_dir="$HOME/.config/containers/systemd"
unit_file="$unit_dir/$name.container"
base="$(cd "$(dirname "$0")/../quadlet-lifecycle" && pwd)"
port=19092
absent(){
  local rc
  if "$@" >/dev/null 2>&1; then return 1; else rc=$?; fi
  test "$rc" = 1
}
port_free(){
  python3 - "$port" <<'PY'
import socket, sys
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", int(sys.argv[1])))
PY
}
# No cleanup ownership before all pre-existing-resource checks have passed.
test ! -e "$unit_file" && test ! -L "$unit_file"
test -z "$(systemctl --user list-unit-files --no-legend --no-pager "$unit" | awk -v u="$unit" '$1==u')"
test -z "$(systemctl --user list-units --all --no-legend --no-pager "$unit" | awk -v u="$unit" '$1==u')"
absent podman container exists "$name"
absent podman volume exists "$volume"
for tag in "$good" "$bad" "$channel"; do absent podman image exists "$tag"; done
port_free
tmp="$(mktemp -d)"
cleanup(){
  local ok=0 active_rc
  systemctl --user stop "$unit" >/dev/null 2>&1 || true
  rm -f -- "$unit_file" || ok=1
  systemctl --user reset-failed "$unit" >/dev/null 2>&1 || true
  systemctl --user daemon-reload >/dev/null 2>&1 || ok=1
  podman rm --force "$name" >/dev/null 2>&1 || true
  podman volume rm "$volume" >/dev/null 2>&1 || true
  for tag in "$channel" "$bad" "$good"; do podman rmi "$tag" >/dev/null 2>&1 || true; done
  # The removal commands are not the retirement oracle.
  systemctl --user show --property=Version >/dev/null 2>&1 || ok=1
  if systemctl --user is-active --quiet "$unit"; then ok=1
  else active_rc=$?; if [[ $active_rc != 3 && $active_rc != 4 ]]; then ok=1; fi; fi
  if [[ -e "$unit_file" || -L "$unit_file" ]]; then ok=1; fi
  absent podman container exists "$name" || ok=1
  absent podman volume exists "$volume" || ok=1
  for tag in "$good" "$bad" "$channel"; do absent podman image exists "$tag" || ok=1; done
  port_free || ok=1
  rm -rf -- "$tmp" || ok=1
  if [[ $ok = 0 ]]; then echo 'OWNED_UNIT_CONTAINER_VOLUME_TAG_PORT_RETIREMENT=PASS'
  else echo 'OWNED_UNIT_CONTAINER_VOLUME_TAG_PORT_RETIREMENT=FAIL'; fi
  return "$ok"
}
on_exit(){
  local rc=$? clean
  trap - EXIT
  set +e
  cleanup; clean=$?
  if [[ $rc != 0 ]]; then exit "$rc"; fi
  exit "$clean"
}
trap on_exit EXIT
mkdir -p "$unit_dir" "$tmp/good" "$tmp/bad"
cp "$base/main.go" "$tmp/good/main.go"
mkdir -p "$tmp/good/bin" "$tmp/bad/bin"
cp "$base/Containerfile" "$tmp/good/Containerfile"
(
  cd "$tmp/good"
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=fixture-good" -o bin/server main.go
)
podman build --pull=never --format oci -t "$good" -f "$tmp/good/Containerfile" "$tmp/good"
cat > "$tmp/bad/main.go" <<'GO'
package main
import ("fmt"; "os")
func main() {
    // Durable synthetic witness of actual bad-process invocation, before READY.
    f, err := os.OpenFile("/state/bad-attempt.txt", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
    if err != nil { os.Exit(3) }
    if _, err = f.WriteString("intentional-failure-before-ready\n"); err != nil { os.Exit(4) }
    if err = f.Sync(); err != nil { os.Exit(5) }
    if err = f.Close(); err != nil { os.Exit(6) }
    fmt.Fprintln(os.Stderr, "INTENTIONAL_READINESS_REFUSAL")
    os.Exit(2)
}
GO
cp "$base/Containerfile" "$tmp/bad/Containerfile"
(
  cd "$tmp/bad"
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/server main.go
)
podman build --pull=never --format oci -t "$bad" -f "$tmp/bad/Containerfile" "$tmp/bad"
good_id="$(podman image inspect --format '{{.Id}}' "$good")"
bad_id="$(podman image inspect --format '{{.Id}}' "$bad")"
test -n "$good_id" && test -n "$bad_id" && test "$good_id" != "$bad_id"
podman tag "$good_id" "$channel"
podman volume create "$volume" >/dev/null
mountpoint="$(podman volume inspect --format '{{.Mountpoint}}' "$volume")"
test -n "$mountpoint"
cat > "$unit_file" <<EOF
[Unit]
Description=Public synthetic controlled rollback fixture
[Container]
ContainerName=$name
Image=$channel
Notify=true
PublishPort=127.0.0.1:$port:8765
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
User=10001:10001
PidsLimit=32
Volume=$volume:/state:U
[Service]
MemoryMax=128M
CPUQuota=20%
TimeoutStartSec=30s
TimeoutStopSec=15s
Restart=no
EOF
systemctl --user daemon-reload
systemctl --user start "$unit"
test "$(systemctl --user is-active "$unit")" = active
first="$(podman inspect --format '{{.Id}}' "$name")"
first_image="$(podman inspect --format '{{.Image}}' "$name")"
test "$first_image" = "$good_id"
http(){ curl --noproxy '*' --fail --silent --show-error --max-time 5 "http://127.0.0.1:$port/$1"; }
http healthz >/dev/null
test "$(http version)" = fixture-good
state="$(http state)"
[[ $state =~ ^[0-9a-f]{64}$ ]]
echo 'INITIAL_GOOD_APP_READY=PASS'
systemctl --user stop "$unit"
podman tag "$bad_id" "$channel"
test "$(podman image inspect --format '{{.Id}}' "$channel")" = "$bad_id"
# Explicitly exercise a failed readiness transition; no auto-restart or auto-update.
if systemctl --user start "$unit"; then
  echo 'BAD_RELEASE_UNEXPECTEDLY_READY'; exit 31
fi
test "$(systemctl --user show -p ActiveState --value "$unit")" = failed
test "$(podman unshare cat "$mountpoint/bad-attempt.txt")" = intentional-failure-before-ready
if http healthz >/dev/null 2>&1; then echo 'BAD_RELEASE_HEALTH_UNEXPECTED'; exit 32; fi
echo 'BAD_RELEASE_EXECUTED_AND_NOT_READY=PASS'
systemctl --user stop "$unit" || true
podman tag "$good_id" "$channel"
test "$(podman image inspect --format '{{.Id}}' "$channel")" = "$good_id"
systemctl --user reset-failed "$unit" || true
systemctl --user start "$unit"
test "$(systemctl --user is-active "$unit")" = active
second="$(podman inspect --format '{{.Id}}' "$name")"
second_image="$(podman inspect --format '{{.Image}}' "$name")"
test -n "$first" && test -n "$second" && test "$first" != "$second"
test "$second_image" = "$good_id"
http healthz >/dev/null
test "$(http version)" = fixture-good
test "$(http state)" = "$state"
echo 'CONTROLLED_IMMUTABLE_IMAGE_ROLLBACK=PASS'
echo 'EXTERNAL_STATE_PRESERVED=PASS'
printf 'GOOD_IMAGE=%s BAD_IMAGE=%s FIRST_CONTAINER=%s RESTORED_CONTAINER=%s STATE_SHA256=%s\n' "$good_id" "$bad_id" "$first" "$second" "$state"
echo 'AUTOMATIC_UPDATE_OR_ROLLBACK=NOT_TESTED'
