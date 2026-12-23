"""Local synthetic MCP server. Principal is a fixture, not authenticated identity."""
import os
import sys
from mcp.server.fastmcp import FastMCP
import store

path = os.environ["DEMO_DB"]
transport = sys.argv[1]
port = int(sys.argv[2]) if transport == "streamable-http" else 8000
server = FastMCP("synthetic-lifecycle", host="127.0.0.1", port=port)

if store.allowed(path, "alice", "reader", "demo.status.v1"):
    @server.tool()
    def demo_status() -> dict[str, str]:
        """Return a fictional status when currently permitted."""
        if not store.allowed(path, "alice", "reader", "demo.status.v1"):
            raise ValueError("CAPABILITY_RETIRED_OR_DENIED")
        return {"status": "ready", "source": "synthetic"}


if __name__ == "__main__":
    server.run(transport=transport)
