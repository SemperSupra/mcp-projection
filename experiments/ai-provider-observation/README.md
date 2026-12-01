# AI provider metadata observation (R1)

A small Go standard-library adapter candidate for read-only native metadata.
It is not a router, vault, account registry, inference service or MCP gateway.
Build with Go 1.23+ and run go test ./... and go vet ./....

- provider-meta describe: code-adjacent operation inventory and auth requirement.
- provider-meta plan OPERATION: distinguishes public read from missing authenticated connection.
- provider-meta normalize OPERATION: reads one native JSON response on stdin and emits only allowlisted metadata. Caller-supplied data is explicitly unverified.
- provider-meta public openrouter.models: one unauthenticated GET of the fixed public catalog endpoint. Redirects rejected; response capped; errors classified, no raw body or auth header. All other network operations return AUTH_REQUIRED.

A zero catalog quote is not a proof of route, account eligibility, quota, pricing completeness, or no incremental charge. Never use these observations as inference authorization. Google model-list pagination and OpenAI project pagination are reported, not silently consumed or marked complete. Native account operations require a separately qualified trusted provider connection and delegated credential-use integration. No raw credentials are accepted.

Reference docs: https://openrouter.ai/docs/api/api-reference/models/get-models ; https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key ; https://openrouter.ai/docs/api/api-reference/credits/get-remaining-credits ; https://ai.google.dev/api/models ; https://developers.openai.com/api/reference/resources/models/methods/list ; https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/methods/list ; https://api-docs.deepseek.com/api/list-models/ ; https://api-docs.deepseek.com/api/get-user-balance/ .

Qualification: synthetic tests on standard public AMD64/ARM64 GitHub runners. One independent public catalog observation on AMD64; optional outcome can be an explicit network/rate/auth/shape boundary rather than a false pass. Account reads, all inference, key management, billing, cloud deployment, OAuth, and authenticated MCP client integration remain out of scope. Use standard upstream/native integrations before adding new operation families.
