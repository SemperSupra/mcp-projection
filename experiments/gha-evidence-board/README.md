# Public GitHub Actions qualification evidence board

Owner: SemperSupra/mcp-projection-dev issue #193.

This original, public-only Go 1.23 stdlib tool produces **actual read-only provider observations** for seven explicitly selected public GitHub Actions run IDs in `SemperSupra/mcp-projection`. It validates public repository ID, exact head SHA, event, terminal state, job labels and artifact metadata, preserving both successful native x64/ARM64 runs and historical failures. Generated JSON, CSV, HTML, SVG and PNG are suitable for human, deterministic automation and agent consumers; selection is **not** an overall reliability statistic.

The workflow uses standard no-charge public GitHub-hosted runners and GitHub's ephemeral job identity, with only `contents:read` and `actions:read`. The token exists only at the runtime read step, is never written to source, logs, images or published artifacts, and the final output scanner refuses a token byte match. No external writes or arbitrary URLs; no private code, worksets, user data or operational configuration; no operator host or protected deployment.

Local tests: `GOTOOLCHAIN=local go test -race -count=1 ./...`, `go vet ./...`, `go build ./...`. Real provider evidence requires a bounded read-only job token, executed only in the public workflow. Passing fixture tests do not establish provider acceptance; GHA logs and artifacts are the truth.

Public main is intentionally untouched. The experiment is a draft PR only. Close the PR to abandon; no service, registry, token or deployment remains after the runner exits.
