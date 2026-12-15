# Native typed MCP outcome contract (public synthetic)

Authority: public validation issue [#191](https://github.com/SemperSupra/mcp-projection-dev/issues/191).

This original, public-only fixture compares a normal Go handler error (the SDK's negative control) with an application-level MCP `IsError` result carrying typed structured content and a nil Go error. It does not import any private application code, contact external providers, use real credentials, issue mutations, or exercise production permissions. Native two-architecture workflow receipts include exact source SHA and JSON test evidence.

A successful fixture validates only pinned Go SDK v1.2.0 response semantics and real loopback Streamable HTTP. It is not approval for live effects or a protected application build. Retain the draft until review; revert by closing the draft PR.
