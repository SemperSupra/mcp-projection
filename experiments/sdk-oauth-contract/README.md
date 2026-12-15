# Public synthetic SDK OAuth contract

Run a bounded client-side OAuth work sample using the public MCP Go SDK v1.9.1, commit 028bb33f610e482a2effb03dc6e7cc5584638fc1. The original request observer uses only the upstream public synthetic authorization-server fixture and local HTTP endpoints. It checks the exact DCR redirect, RFC 8707 resource in both authorization and token requests, and S256 verifier binding. Selected unchanged upstream positive/negative tests complement the independent observer. No real identity provider, account, credential, hosted application, or deployment is involved.

Standard public x64 and ARM64 jobs are bounded and use only public dependencies with Go module verification. This is donor-client evidence, not provider interoperability, general security acceptance, or production readiness.
