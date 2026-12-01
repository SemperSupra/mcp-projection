# Initial public-read Tool Belt integration

An isolated qualification candidate, not an installed service or production
OAuth implementation. Use the existing digest-pinned Agentgateway, an existing
public synthetic JWT issuer helper, and the exact previously qualified Go AI
metadata CLI. Two read-only upstreams: a fixed public GitHub repository
metadata operation, and one fixed public OpenRouter model-catalog operation.

No account credentials, private inputs, inference, unrestricted command
execution, or live administration. The gateway is the only client-facing
path in the test. Loopback-only test health ports on the disposable runner
allow independent verification of upstream call counts, not a production
authorization boundary. Each bearer is synthetic, short-lived, and generated
on the runner; no token or private key is exported. Separate client/tenant,
belt and snapshot claims; check denied calls before upstream dispatch.
The selected belt can restrict, not expand, authority.

Run the PR-triggered workflow on standard AMD64 and ARM64 public runners.
Evidence records exact source and dependency revisions, actual gateway
identity, independent calls, denials, restart with the same configuration,
and teardown. Actual OAuth, client registration, persistent host, credential
custody, private resources, current work authority, real-time revocation,
and production acceptance remain separate gates.
