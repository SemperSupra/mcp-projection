# Public-safe Podman Quadlet generator qualification

This independently scoped, original public-only compatibility fixture has its private workset authorization and consumer coordination recorded outside this repository.

Original synthetic Quadlet and generator-check script only. Real Podman/systemd generator is exercised *without* starting a container, pulling images, mounting secrets, accessing a network listener or touching an Oracle host. No private GHOPS source, operational secrets or real host settings are included.

Two independent standard-public GHA matrix jobs use Ubuntu 24.04 x64 and ARM64, bounded 10 minutes, max parallel 2. They check native Podman package and user-mode Quadlet generator and validate generated unit details (autoupdate label, loopback-only port, memory size, image).

This is generator compatibility only, not proof of actual rootless service lifecycle, user linger, registry tag verification, health-gated rollback, persistent journal, no data leakage, cgroup support or GHCR credentials. Source failure should remain visible. If a hosted runner requires package installation, apt handles only public Ubuntu packages.

## First observed native failure

[Run 49085466775](https://github.com/SemperSupra/mcp-projection/actions/runs/49085466775) on Ubuntu 24.04 x64 and arm64 installed Podman 4.9.3; its user generator REJECTED `[Container] Memory=128m` as `unsupported key 'Memory' in group 'Container'`. This failure is retained, not counted as success. The second rep moves memory enforcement to systemd `[Service] MemoryMax=128M`, which needs independent native proof. The actual Oracle Podman version and cgroup v2 remain UNKNOWN.

## Semantic readiness correction

Second [run 49085535184](https://github.com/SemperSupra/mcp-projection/actions/runs/49085535184) passed structural generation on both Podman 4.9.3 x64/ARM64 after using systemd `[Service] MemoryMax=128M`. However, generator emitted `--sdnotify=conmon` despite input `Notify=healthy`, which means **container launch**, not verified health, controls systemd readiness on this version. Podman v4.9.3 documentation documents only `Notify=true` as `--sdnotify=container`; v5.0+ documents `Notify=healthy`. See https://docs.podman.io/en/v4.9.3/markdown/podman-systemd.unit.5.html and https://docs.podman.io/en/v5.2.0/markdown/podman-systemd.unit.5.html .

Third rep changes `Notify=true` and asserts actual generated `--sdnotify=container` for the older-compatible application-originated readiness path. The Go **application must actually emit systemd READY only after preflight** before this can qualify a self-updater; source-only generator PASS never proves runtime readiness or rollback. The Oracle Podman version is still unobserved. Never present `Notify=healthy` with `--sdnotify=conmon` as health-based readiness.
