import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
import store

SERVER = str(Path(__file__).with_name("server.py"))


@asynccontextmanager
async def session_for(path, transport):
    env = dict(os.environ, DEMO_DB=path)
    if transport == "stdio":
        params = StdioServerParameters(command=sys.executable, args=[SERVER, "stdio"], env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session
        return
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen([sys.executable, SERVER, transport, str(port)], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(150):
            if process.poll() is not None:
                raise RuntimeError("HTTP server exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                await asyncio.sleep(0.1)
        else:
            raise TimeoutError("HTTP server did not start")
        async with streamable_http_client(f"http://127.0.0.1:{port}/mcp") as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


async def exercise(path, transport):
    async with session_for(path, transport) as session:
        tools = await session.list_tools()
        if [t.name for t in tools.tools] != ["demo_status"]:
            raise AssertionError("Unexpected initial discovery")
        result = await session.call_tool("demo_status", {})
        if result.isError:
            raise AssertionError("Initial call failed")
        store.change(path, 1, "retire", "demo.status.v1")
        # A previously discovered tool must still reject calls after retirement.
        denied = await session.call_tool("demo_status", {})
        if not denied.isError:
            raise AssertionError("Retired capability was invoked")
    async with session_for(path, transport) as session:
        if (await session.list_tools()).tools:
            raise AssertionError("Retired capability advertised after restart")


class TransportTests(unittest.TestCase):
    def test_stdio(self):
        self.run_transport("stdio")

    def test_streamable_http(self):
        self.run_transport("streamable-http")

    def run_transport(self, transport):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "state.db")
            store.initialize(path)
            asyncio.run(asyncio.wait_for(exercise(path, transport), timeout=60))


if __name__ == "__main__":
    unittest.main()
