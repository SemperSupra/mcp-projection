# Ephemeral MCP public qualification

Isolated research fixture only. Source derived from the same owner's existing public MCP worker (SemperSupra/agent-dispatch, public Git blob 55c6f6e069d90b574319df6da9fc0edc16aecfe5), with a narrow non-browser guard and two embedded public synthetic method revisions. No runtime dependency on another service or repository. No production service, account access, deployment or release.

The only application capabilities are a static ping and resolution of two immutable synthetic text fixtures by exact revision and SHA-256. No shell, arbitrary file paths, network fetch, user data or secrets. The fixture binds loopback only. Public Quick Tunnel test is a temporary JSON-only read-only canary; no claim of authenticated production exposure or full protocol conformance.

The tests use an independent stdlib HTTP client. They exercise positive and negative operations, fixture version and digest mismatches, unsupported operations, Origin denial, bounded process lifecycle and teardown. The public workflow uses standard hosted runners, contents:read, no private data and no account credentials. Logs/receipts never include a temporary endpoint URL. No merge or deployment implied by test success.
