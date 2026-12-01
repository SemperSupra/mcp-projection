#!/usr/bin/env bash
# Disposable public-safe experiment. No persistent host or account access.
set -euo pipefail
export BELT_STATE="$RUNNER_TEMP/belt-state"
export ISSUER_HELPER="$GITHUB_WORKSPACE/prior-auth/experiments/mcp-jwt-authz"
export GATEWAY_IMAGE="cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
work="$GITHUB_WORKSPACE/experiments/operational-belt"
out="$RUNNER_TEMP/belt-receipts"
mkdir -p "$out" "$RUNNER_TEMP/belt-build"
cleanup() {
  local rc=$?
  set +e
  docker rm -f belt-gateway belt-github belt-openrouter >/dev/null 2>&1
  docker network rm belt-rdte >/dev/null 2>&1
  docker image rm belt-upstream:fixture >/dev/null 2>&1
  rm -rf "$BELT_STATE" "$RUNNER_TEMP/belt-build"
  if docker inspect belt-gateway belt-github belt-openrouter >/dev/null 2>&1; then
    echo "cleanup inspection did not establish absence"; rc=1
  fi
  python3 - "$out/cleanup.json" <<'PY'
import json,pathlib,subprocess,sys,os
names=("belt-gateway","belt-github","belt-openrouter")
absent={n:subprocess.run(["docker","inspect",n],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0 for n in names}
network_absent=subprocess.run(["docker","network","inspect","belt-rdte"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
docker_ready=subprocess.run(["docker","info"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
result={"source_sha":os.environ["QUALIFICATION_SHA"],"run_id":os.environ["GITHUB_RUN_ID"],"containers_absent":absent,"network_absent":network_absent,"docker_inspect_available":docker_ready,"issuer_state_removed":not pathlib.Path(os.environ["BELT_STATE"]).exists()}
pathlib.Path(sys.argv[1]).write_text(json.dumps(result,indent=2)+"\n")
sys.exit(0 if docker_ready and all(absent.values()) and network_absent and result["issuer_state_removed"] else 1)
PY
  if test "$?" != 0; then rc=1; fi
  exit "$rc"
}
trap cleanup EXIT
test "$(git -C "$GITHUB_WORKSPACE" rev-parse HEAD)" = "$QUALIFICATION_SHA"
test "$(git -C "$GITHUB_WORKSPACE/provider-source" rev-parse HEAD)" = e3a77ac1735ae9f2e30a8e068d06b4309c60c441
test "$(git -C "$GITHUB_WORKSPACE/prior-auth" rev-parse HEAD)" = ea198e844e6989fc1a9bea77ab6367725d34ac9a
go -C "$work" vet ./...
go -C "$work" build -trimpath -o "$RUNNER_TEMP/belt-build/upstream" .
go -C "$GITHUB_WORKSPACE/provider-source/experiments/ai-provider-observation" build -trimpath -o "$RUNNER_TEMP/belt-build/provider-meta" .
cp "$work/Dockerfile" "$RUNNER_TEMP/belt-build/"
cp /etc/ssl/certs/ca-certificates.crt "$RUNNER_TEMP/belt-build/"
docker build --network none -t belt-upstream:fixture "$RUNNER_TEMP/belt-build"
python3 "$work/probe.py" prepare
docker network create belt-rdte >/dev/null
for role in github openrouter; do
  port=39101; test "$role" = github || port=39102
  docker run -d --name "belt-$role" --network belt-rdte -p "127.0.0.1:$port:8080" --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL --security-opt no-new-privileges --memory 256m --cpus 1 --pids-limit 64 belt-upstream:fixture "$role" >/dev/null
done
for port in 39101 39102; do
  ready=no
  for i in $(seq 1 30); do
    if curl -fsS --max-time 2 "http://127.0.0.1:$port/health" >/dev/null; then ready=yes; break; fi
    sleep 0.3
  done
  test "$ready" = yes
done
docker pull "$GATEWAY_IMAGE"
start_gateway() {
  docker run -d --name belt-gateway --network belt-rdte -p 127.0.0.1:39200:39200 --read-only --cap-drop ALL --security-opt no-new-privileges --memory 512m --cpus 1 --pids-limit 128 \
  --mount "type=bind,source=$BELT_STATE/config.yaml,target=/config.yaml,readonly" \
  --mount "type=bind,source=$BELT_STATE/jwks.json,target=/keys/jwks.json,readonly" "$GATEWAY_IMAGE" -f /config.yaml >/dev/null
  ready=no
  for i in $(seq 1 40); do
    status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:39200/mcp || true)
    if test "$status" = 401 || test "$status" = 403; then ready=yes; break; fi
    sleep 0.3
  done
  test "$ready" = yes || { echo "gateway auth readiness failed"; exit 1; }
}
start_gateway
python3 "$work/probe.py" test --phase initial --output "$out/initial.json"
first=$(docker inspect -f '{{.Id}}' belt-gateway)
docker rm -f belt-gateway >/dev/null
start_gateway
second=$(docker inspect -f '{{.Id}}' belt-gateway)
test "$first" != "$second"
python3 "$work/probe.py" test --phase recreated --output "$out/recreated.json"
python3 - "$out/lifecycle.json" <<'PY'
import json,pathlib,os,sys,hashlib
p=pathlib.Path(os.environ["BELT_STATE"])
out={"source_sha":os.environ["QUALIFICATION_SHA"],"run_id":os.environ["GITHUB_RUN_ID"],"gateway_recreated":True,
"config_sha256":hashlib.sha256((p/"config.yaml").read_bytes()).hexdigest(),"architecture":os.uname().machine}
pathlib.Path(sys.argv[1]).write_text(json.dumps(out,indent=2)+"\n")
PY
