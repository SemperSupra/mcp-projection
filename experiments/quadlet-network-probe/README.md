# Public native Quadlet network generator experiment

Owning DLE: SemperSupra/mcp-projection-dev issue #194. Independent follow-on to the earlier single-loopback synthetic generator experiment.

This original, entirely **public-safe** Go 1.23 standard-library CLI creates six neutral disposable Quadlet unit fixtures using ports **19090–19093** and an unpulled public image reference. It invokes only the installed native Podman Quadlet generator with `--user --dryrun`, recording any rejection and the observed additional published ports or host-network options. It does **not** run Podman containers, bind sockets, change systemd, configure host networking, issue tokens or contact provider APIs. The generated inputs/logs, JSON/CSV/HTML/SVG summary and checksums are evidence, not release authority.

Native AMD64 and ARM64 qualification runs on standard free public GitHub-hosted Ubuntu runners through the PR workflow; Go, checkout, setup-go and artifact upload are pinned. The workflow preserves rejections as observations; only a basic single-loopback/App READY control is mandatory for baseline generator qualification. There are no protected credentials or private inputs.

A successful native probe characterizes only upstream generator output for these neutral fixtures; it does not qualify any protected application's private source, rootless runtime, host firewall, secrets, tunnel, OCI host or systemd activation. The draft is intentionally unmerged; abandon it to roll back.