"""Protocol-level synthetic list change test. Management tool is fixture-only."""
import asyncio
import unittest
from mcp import types
from mcp.server.fastmcp import Context, FastMCP
from mcp.shared.memory import create_connected_server_and_client_session


async def exercise():
    server = FastMCP("synthetic-dynamic-list")
    changed = asyncio.Event()

    def demo_status() -> str:
        """Return a fictional status."""
        return "ready"

    server.add_tool(demo_status)

    @server.tool()
    async def set_available(enabled: bool, ctx: Context) -> bool:
        """Fixture-only toggle for protocol testing."""
        if enabled:
            server.add_tool(demo_status)
        else:
            server.remove_tool("demo_status")
        await ctx.request_context.session.send_tool_list_changed()
        return enabled

    async def handle(message):
        if isinstance(message, types.ServerNotification) and isinstance(
                message.root, types.ToolListChangedNotification):
            changed.set()

    async with create_connected_server_and_client_session(server, message_handler=handle) as client:
        async def names():
            return {tool.name for tool in (await client.list_tools()).tools}

        if await names() != {"demo_status", "set_available"}:
            raise AssertionError("initial discovery")
        if (await client.call_tool("demo_status", {})).isError:
            raise AssertionError("initial call")
        for enabled in (False, True):
            changed.clear()
            result = await client.call_tool("set_available", {"enabled": enabled})
            if result.isError:
                raise AssertionError("fixture toggle failed")
            await asyncio.wait_for(changed.wait(), timeout=5)
            if ("demo_status" in await names()) != enabled:
                raise AssertionError("discovery did not follow notification")
            if (await client.call_tool("demo_status", {})).isError == enabled:
                raise AssertionError("call result disagrees with availability")


class DynamicTests(unittest.TestCase):
    def test_notifications(self):
        asyncio.run(asyncio.wait_for(exercise(), timeout=30))


if __name__ == "__main__":
    unittest.main()
