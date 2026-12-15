#!/usr/bin/env bash
# Run only on a disposable standard public GitHub Actions runner. No real secrets.
set -euo pipefail
cd "$(dirname "$0")"
: "${GITHUB_RUN_ID:?GitHub Actions test runner required}"
: "${GITHUB_RUN_ATTEMPT:?GitHub Actions attempt required}"
uid="$(id -u)"
if [ "$uid" = 0 ]; then echo 'ROOTLESS_IDENTITY_MISSING'; exit 21; fi
podman --version
systemctl --version | head -n 1
if podman auto-update --help 2>/dev/null | grep -Eq '(^|[[:space:]])--filter([=,[:space:]]|$)'; then
  scoped_auto_update=YES
else
  scoped_auto_update=NO
fi
printf 'PODMAN_SCOPED_AUTOUPDATE_SUPPORTED=%s\n' "$scoped_auto_update"

# First-pass observation; don't create another systemd user manager or change
# the runner's login/linger settings to hide missing native capability.
if ! systemctl --user show --property=Version >/dev/null 2>&1; then
  echo 'SYSTEMD_USER_MANAGER_UNAVAILABLE'
  exit 22
fi

image='localhost/public-quadlet-lifecycle:channel'
volume="ghops-public-lifecycle-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
unit='ghops-fixture-lifecycle.service'
unit_dir="$HOME/.config/containers/systemd"
unit_file="$unit_dir/ghops-fixture-lifecycle.container"
mkdir -p "$unit_dir" bin
cleanup(){
  systemctl --user stop "$unit" >/dev/null 2>&1 || true
  rm -f "$unit_file"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  podman rm --force ghops-public-lifecycle >/dev/null 2>&1 || true
  podman volume rm --force "$volume" >/dev/null 2>&1 || true
  podman rmi "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

podman volume create "$volume" >/dev/null
cat > "$unit_file" <<EOF
[Unit]
Description=Original public-only Quadlet lifecycle fixture
[Container]
ContainerName=ghops-public-lifecycle
Image=$image
AutoUpdate=local
Notify=true
PublishPort=127.0.0.1:19091:8765
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
User=10001:10001
PidsLimit=32
HealthCmd=/server --healthcheck
HealthInterval=5s
HealthTimeout=2s
HealthRetries=3
HealthStartPeriod=10s
Volume=$volume:/state:U
Label=com.example.fixture=ghops189
[Service]
MemoryMax=128M
CPUQuota=20%
TimeoutStartSec=45s
TimeoutStopSec=15s
Restart=on-failure
[Install]
WantedBy=default.target
EOF
build_version(){
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$1" -o bin/server main.go
  podman build --format oci -t "$image" -f Containerfile .
}

build_version fixture-one
systemctl --user daemon-reload
systemctl --user start "$unit"
test "$(systemctl --user is-active "$unit")" = active
first="$(podman inspect ghops-public-lifecycle --format '{{.Id}}')"
test -n "$first"
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:19091/healthz >/dev/null
first_version="$(curl --fail --silent --show-error --max-time 5 http://127.0.0.1:19091/version)"
state1="$(curl --fail --silent --show-error --max-time 5 http://127.0.0.1:19091/state)"
test "$first_version" = fixture-one
test "${#state1}" = 64

echo 'APP_OWNED_READY_FIRST=PASS'
build_version fixture-two
if [ "$scoped_auto_update" = YES ]; then
  echo 'AUTOUPDATE_MODE=SCOPED_LOCAL'
  podman auto-update --filter label=com.example.fixture=ghops189 --rollback=true
else
  # Deliberately refuse unscoped auto-update on a shared-user installation.
  echo 'AUTOUPDATE_MODE=BLOCKED_UNSCOPED'
  systemctl --user restart "$unit"
  echo 'RESTART_MODE=SYSTEMD_RESTART_ONLY'
fi
test "$(systemctl --user is-active "$unit")" = active
second="$(podman inspect ghops-public-lifecycle --format '{{.Id}}')"
test "$first" != "$second"
second_version="$(curl --fail --silent --show-error --max-time 5 http://127.0.0.1:19091/version)"
state2="$(curl --fail --silent --show-error --max-time 5 http://127.0.0.1:19091/state)"
test "$second_version" = fixture-two
test "$state1" = "$state2"
printf 'QUADLET_NATIVE_REPLACEMENT=PASS\nEXTERNAL_STATE_PRESERVED=PASS\n'
