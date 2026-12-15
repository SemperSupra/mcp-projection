# Synthetic Go MCP SDK ABI / Streamable HTTP qualification

A deliberately small public-domain-style original *synthetic* test fixture for `github.com/modelcontextprotocol/go-sdk v1.2.0`. It validates the documented typed `mcp.AddTool` callback, Streamable HTTP stateless JSON responses, tools/list, tools/call, input-schema refusal, and a simple HTTP authentication-wrapper negative control. No GitHub administrative operations or real credentials.

Run on a network-capable public workcell:
```sh
cd experiments/mcp-go-sdk-abi
go mod tidy
go test -race -count=1 -v ./...
go vet ./...
```

Public GitHub Actions uses standard Ubuntu x64 and ARM64 runners independently, max two jobs, timeout ten minutes each. No private source, user data or secrets are used. Passing results establish **only public SDK compatibility for this fixture**; they do not prove any other application links, private artifacts can be safely published, authenticated tunneling works, or production readiness.
