#!/usr/bin/env bash
# Original public-safe generator test. No container, secret or update effect.
set -euo pipefail
printf 'runner_arch=%s\n' "$(uname -m)"
command -v podman >/dev/null || { echo "PODMAN_NOT_INSTALLED"; exit 21; }
podman --version
generator=""
for path in /usr/lib/systemd/system-generators/podman-system-generator /usr/libexec/podman/quadlet /usr/lib/systemd/user-generators/podman-user-generator /usr/lib/systemd/user-generators/podman-system-generator /usr/libexec/podman/podman-system-generator; do
  if test -x "$path"; then generator="$path"; break; fi
done
if test -z "$generator"; then
  generator="$(find /usr/lib /usr/libexec /usr/local/lib -type f \( -name 'podman-system-generator' -o -name 'podman-user-generator' \) -print -quit 2>/dev/null || true)"
fi
test -n "$generator" && test -x "$generator" || { echo "GENERATOR_NOT_FOUND"; exit 22; }
printf 'generator=%s\n' "$generator"
src="$(pwd)/experiments/quadlet-generator"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
set +e
QUADLET_UNIT_DIRS="$src" "$generator" --user --dryrun > "$out/generator.log" 2>&1
rc=$?
set -e
cat "$out/generator.log"
if test "$rc" -ne 0; then echo "GENERATOR_FAILURE:$rc"; exit "$rc"; fi
grep -q 'public-quadlet-fixture' "$out/generator.log" || { echo "MISSING_UNIT"; exit 23; }
for token in 'quay.io/libpod/alpine' 'io.containers.autoupdate' '127.0.0.1:19090' 'MemoryMax=128M'; do
  if ! grep -Fq "$token" "$out/generator.log"; then
    echo "MISSING_GENERATED_TOKEN:$token"
    exit 24
  fi
done
if grep -Eq -- '--publish(=|[[:space:]])0\.0\.0\.0:' "$out/generator.log"; then
  echo "UNEXPECTED_PUBLIC_LISTENER"; exit 25
fi
if ! grep -Fq -- '--sdnotify=container' "$out/generator.log"; then
  echo "CONTAINER_READY_NOTIFY_UNSUPPORTED"; exit 26
fi
echo "QUADLET_GENERATOR_SOURCE_CONFORMANCE=PASS_APP_NOTIFY"
