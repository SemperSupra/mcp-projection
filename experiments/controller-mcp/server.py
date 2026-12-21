"""Stdio MCP projection for public synthetic controller fixtures only."""
import argparse
import asyncio
import json
import subprocess

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

TOOLS = {"demo_status": "demo.status", "demo_other": "demo.other", "demo_admin": "demo.admin"}


def create_server(controller, state, principal):
    server = Server("synthetic-controller-projection")

    async def allowed(tool):
        try:
            result = await asyncio.to_thread(
                subprocess.run,
                [controller, "allow", "-state", state, "-principal", principal, "-tool", tool],
                capture_output=True, text=True, timeout=10, check=True)
            decision = json.loads(result.stdout)
            return decision.get("status") == "DECIDED" and decision.get("allowed") is True
        except (OSError, ValueError, subprocess.SubprocessError):
            return False

    @server.list_tools()
    async def list_tools():
        result = []
        for name, tool in TOOLS.items():
            if await allowed(tool):
                result.append(types.Tool(name=name, description="Read a fictional status.",
                                         inputSchema={"type": "object", "properties": {},
                                                      "additionalProperties": False}))
        return result

    @server.call_tool()
    async def call_tool(name, arguments):
        tool = TOOLS.get(name)
        if arguments or tool is None or not await allowed(tool):
            return types.CallToolResult(isError=True, content=[
                types.TextContent(type="text", text="CAPABILITY_DENIED")])
        return types.CallToolResult(content=[
            types.TextContent(type="text", text=json.dumps({"status": "ready", "source": "synthetic", "tool": tool}))])

    return server


async def serve(args):
    server = create_server(args.controller, args.state, args.principal)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--controller", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--principal", required=True)
    asyncio.run(serve(parser.parse_args()))
