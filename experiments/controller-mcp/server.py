"""Stdio MCP projection for public synthetic controller fixtures only."""
import argparse
import asyncio
import json
import subprocess

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

TOOLS = {"demo_status": "demo.status", "demo_other": "demo.other", "demo_admin": "demo.admin"}


def create_server(controller, state, principal, tools=TOOLS):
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
        for name, tool in tools.items():
            if await allowed(tool):
                result.append(types.Tool(name=name, description="Read a fictional status.",
                                         inputSchema={"type": "object", "properties": {},
                                                      "additionalProperties": False}))
        return result

    @server.call_tool()
    async def call_tool(name, arguments):
        tool = tools.get(name)
        if arguments or tool is None or not await allowed(tool):
            return types.CallToolResult(isError=True, content=[
                types.TextContent(type="text", text="CAPABILITY_DENIED")])
        return types.CallToolResult(content=[
            types.TextContent(type="text", text=json.dumps({"status": "ready", "source": "synthetic", "tool": tool}))])

    return server


async def serve(args):
    tools = TOOLS
    if args.tool_map:
        # A local fixture mapping supplied by the test host.
        with open(args.tool_map, encoding="utf-8") as source:
            tools = json.load(source)
        if not isinstance(tools, dict) or not set(tools).issubset(TOOLS):
            raise ValueError("INVALID_TOOL_MAP")
        if not all(isinstance(v, str) and len(v) <= 129 for v in tools.values()):
            raise ValueError("INVALID_TOOL_MAP")
    server = create_server(args.controller, args.state, args.principal, tools)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--controller", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--principal", required=True)
    parser.add_argument("--tool-map")
    asyncio.run(serve(parser.parse_args()))
