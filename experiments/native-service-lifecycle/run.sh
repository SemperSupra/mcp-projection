#!/usr/bin/env bash
# Public synthetic disposable-host lifecycle experiment. Never run on a retained host.
set -euo pipefail
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
[[ $GITHUB_RUN_ID =~ ^[0-9]+$ && $GITHUB_RUN_ATTEMPT =~ ^[0-9]+$ ]]
test "$(id -u)" != 0
test "$(ps -p 1 -o comm=)" = systemd
sudo -n true
go version
systemctl --version | head -n 1
export GOTOOLCHAIN=local GO111MODULE=on GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOFLAGS="" GOWORK=off
go env GOARCH
name="public-native-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
account="syn$(printf '%s' "$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT" | sha256sum | cut -c1-16)"
root="/opt/$name"
binary="$root/fixture"
cfg="$root/environment"
unit="$name.service"
unitfile="/etc/systemd/system/$unit"
runtime="/run/$name"
# Before acquiring ownership, require absence. Never delete existing resources.
test ! -e "$root" && test ! -L "$root"
test ! -e "$runtime" && test ! -L "$runtime"
test ! -e "$unitfile" && test ! -L "$unitfile"
test "$(systemctl show -p LoadState --value "$unit")" = not-found
if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then exit 1; fi
tmp="$(mktemp -d)"
owned_account=0
owned_root=0
owned_unit=0
port=""
pid=""
cleanup(){
  local prior=$? ok=0
  set +e
  if test "$owned_unit" = 1; then
    sudo systemctl stop "$unit" || ok=1
    sudo systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    sudo rm -f -- "$unitfile" || ok=1
    sudo systemctl daemon-reload || ok=1
    test "$(systemctl show -p LoadState --value "$unit")" = not-found || ok=1
  fi
  if test -n "$port"; then
    python3 - "$port" <<'PY' || ok=1
import errno, socket, sys
with socket.socket() as s:
    s.settimeout(1)
    assert s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == errno.ECONNREFUSED
PY
  fi
  if test "$owned_root" = 1; then
    sudo rm -f -- "$binary" "$cfg" || ok=1
    sudo rmdir -- "$root" || ok=1
  fi
  if test "$owned_account" = 1; then
    sudo userdel "$account" || ok=1
    if getent group "$account" >/dev/null; then sudo groupdel "$account" || ok=1; fi
  fi
  rm -f -- "$tmp/a/main.go" "$tmp/b/main.go" "$tmp/a/go.mod" "$tmp/b/go.mod" "$tmp/a/fixture" "$tmp/b/fixture" || ok=1
  for d in "$tmp/a" "$tmp/b"; do if test -d "$d"; then rmdir "$d" || ok=1; fi; done
  rmdir "$tmp" || ok=1
  test ! -e "$root" && test ! -e "$runtime" && test ! -e "$unitfile" && test ! -e "$tmp" || ok=1
  if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then ok=1; fi
  if test "$ok" = 0; then echo OWNED_RESOURCE_RETIREMENT=PASS; else echo OWNED_RESOURCE_RETIREMENT=FAIL; fi
  if test "$prior" = 0 && test "$ok" = 0; then exit 0; else exit 1; fi
}
trap cleanup EXIT
mkdir "$tmp/a" "$tmp/b"
for d in a b; do
  cp experiments/native-service-lifecycle/main.go "$tmp/$d/main.go"
  cp experiments/native-service-lifecycle/go.mod "$tmp/$d/go.mod"
  (cd "$tmp/$d" && go build -trimpath -buildvcs=false -o fixture .)
done
sha256sum "$tmp/a/fixture" "$tmp/b/fixture"
go tool buildid "$tmp/a/fixture"
go tool buildid "$tmp/b/fixture"
go version -m "$tmp/a/fixture"
go version -m "$tmp/b/fixture"
cmp "$tmp/a/fixture" "$tmp/b/fixture"
file "$tmp/a/fixture"
readelf -h "$tmp/a/fixture"
if readelf -l "$tmp/a/fixture" | grep -q INTERP; then exit 1; fi
go version -m "$tmp/a/fixture"
echo NATIVE_REPEAT_BUILD=PASS
owned_account=1
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$account"
owned_root=1
sudo install -d -m 0755 "$root"
sudo install -m 0755 "$tmp/a/fixture" "$binary"
write_mode(){
  printf 'FIXTURE_MODE=%s\n' "$1" | sudo tee "$cfg" >/dev/null
  sudo chmod 0600 "$cfg"
}
write_mode ready
sudo -u "$account" test ! -r "$cfg"
sudo -u "$account" test ! -w "$binary"
owned_unit=1
sudo tee "$unitfile" >/dev/null <<EOF
[Unit]
Description=Public synthetic disposable service
[Service]
Type=simple
User=$account
Group=$account
EnvironmentFile=$cfg
Environment=FIXTURE_RUNTIME=$runtime
ExecStart=$binary
RuntimeDirectory=$name
RuntimeDirectoryMode=0750
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
Restart=no
TimeoutStopSec=5s
EOF
sudo systemd-analyze verify "$unitfile"
sudo systemctl daemon-reload
ready(){
  local attempt candidate
  for attempt in $(seq 1 30); do
    if sudo test -f "$runtime/endpoint"; then
      candidate="$(sudo cat "$runtime/endpoint")"
      if [[ $candidate =~ ^[0-9]{1,5}$ ]] && test "$candidate" -gt 0 && test "$candidate" -le 65535; then
        if test "$(curl --noproxy '*' --fail --silent --max-time 1 "http://127.0.0.1:$candidate/ping" || true)" = pong; then
          port="$candidate"
          pid="$(systemctl show -p MainPID --value "$unit")"
          test "$pid" -gt 1
          test "$(sudo awk '/^Uid:/{print $2}' "/proc/$pid/status")" = "$(id -u "$account")"
          test "$(sudo awk '/^NoNewPrivs:/{print $2}' "/proc/$pid/status")" = 1
          sudo ss -H -ltnp | awk -v needle="pid=$pid," -v addr="127.0.0.1:$port" 'index($0,needle){n++; if($4==addr) m++} END{exit !(n==1 && m==1)}'
          return 0
        fi
      fi
    fi
    sleep 1
  done
  return 1
}
stopped(){
  sudo systemctl stop "$unit"
  test "$(systemctl show -p MainPID --value "$unit")" = 0
  sudo test ! -e "$runtime/endpoint"
  python3 - "$port" <<'PY'
import errno, socket, sys
with socket.socket() as s:
    s.settimeout(1)
    assert s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == errno.ECONNREFUSED
PY
  port=""
}
sudo systemctl start "$unit"
ready
firstpid="$pid"
echo INITIAL_READINESS_AND_UID=PASS
stopped
write_mode invalid
sudo systemctl start "$unit" || true
for attempt in $(seq 1 15); do
  if systemctl is-failed --quiet "$unit"; then break; fi
  sleep 1
done
systemctl is-failed --quiet "$unit"
test "$(systemctl show -p ExecMainStatus --value "$unit")" = 2
test "$(systemctl show -p MainPID --value "$unit")" = 0
sudo test ! -e "$runtime/endpoint"
echo INVALID_CONFIG_NO_READINESS=PASS
sudo systemctl reset-failed "$unit"
write_mode ready
sudo systemctl start "$unit"
ready
test "$pid" != "$firstpid"
echo CONTROLLED_RECOVERY=PASS
stopped
echo LOOPBACK_STOP=PASS
