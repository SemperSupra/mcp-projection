# Public synthetic disposable scratch-container RDT&E

Owner [MCP Projection dev #188](https://github.com/SemperSupra/mcp-projection-dev/issues/188), private GHOPS R7 consumer IaC #757/#769.

This original, fully public-safe test compiles a static Go binary into a scratch OCI image, starts two independently created rootless Podman containers sequentially, and checks that an external named volume preserves a uniquely initialized state sentinel after the first container has been removed. The root filesystem is read-only, network disabled, capabilities dropped, the runtime UID is 10001, memory and PID limits are requested, and no secret mounts exist.

The job only runs on standard free-tier public Ubuntu x64/ARM64 GitHub Actions for development/test. No private source, credentials, GHCR deployment image, service or Oracle resource is involved.

The first live run must be treated as a measured experiment. A failure from rootless UID mapping, OCI storage, permission/volume ownership, missing Podman, cgroup2 or runner policy is meaningful evidence, not permission to weaken production controls. The cleanup trap attempts to remove the test volume and image; GHA runner is disposable.

Acceptance does not establish GHOPS production readiness, secret custody, systemd/Quadlet service activation, auto-update signature/rollback or DLE/CPE live functionality.

## First real native failure and correction

[Run 49086959115](https://github.com/SemperSupra/mcp-projection/actions/runs/49086959115) failed on both Podman 4.9.3 architectures after successfully building scratch images and completing both rootless container runs. The test readbacks for state/identity/readonly all passed, but the scripted CID file vanished because `podman run --rm` removes it. This was an **observer harness failure**, not a container failure. The second rep explicitly retains stopped containers until `podman inspect` captures unique IDs and verifies removal of the first before creating the second, with complete cleanup trap. No production service involved.
