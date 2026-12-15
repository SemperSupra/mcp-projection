# Public synthetic native client composition

Independent extension of the library-level synthetic OAuth work sample in public PR #55. Uses pinned public MCP Go SDK v1.9.1 (028bb33f610e482a2effb03dc6e7cc5584638fc1), a public upstream fake authorization server, an actual disposable loopback callback and real stateless Streamable HTTP client/server. The fixture verifies callback state and one-use behavior, an initial unauthorized challenge, successful authenticated initialization, exact synthetic tool discovery and one fixed tool result. It rejects unauthenticated access and wrong, duplicate or replayed callback state.

This is a test of a generic client composition, not a deployed native client, real provider identity, external entitlement, credential store or production acceptance. The callback port is dynamically allocated only in the fixture; no real callback is registered.
