"""Exercise the synthetic controller projection through real MCP stdio sessions."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@unittest.skipUnless(os.environ.get("BELTCTL"), "native controller requires BELTCTL")
class ControllerMCPTests(unittest.TestCase):
    def test_discovery_call_and_controller_changes(self):
        asyncio.run(asyncio.wait_for(self.exercise(), timeout=60))

    async def exercise(self):
        controller = os.environ["BELTCTL"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = str(root / "state.json")
            seed = {
                "schema": "g1-go-belt-controller/v1", "generation": 1,
                "belts": {
                    "reader": {"version": 1, "tools": ["demo.status"]},
                    "operator": {"version": 1, "tools": ["demo.other"]},
                    "admin": {"version": 1, "tools": ["demo.admin"]}},
                "principals": {
                    "alice": {"selected": "reader", "revoked": False, "grants": ["demo.status", "demo.other"]},
                    "bob": {"selected": "admin", "revoked": False, "grants": ["demo.admin"]}}}
            (root / "seed.json").write_text(json.dumps(seed))
            def cli(op, *args):
                p = subprocess.run([controller, op, "-state", state, *args],
                                   capture_output=True, text=True, check=True, timeout=10)
                return json.loads(p.stdout)
            self.assertEqual(cli("init", "-seed", str(root / "seed.json"))["status"], "INITIALIZED")
            server = str(Path(__file__).with_name("server.py").resolve())
            def params(principal):
                return StdioServerParameters(command=sys.executable,
                    args=[server, "--controller", controller, "--state", state, "--principal", principal])
            async with stdio_client(params("alice")) as (ar, aw):
                async with ClientSession(ar, aw) as alice:
                    await alice.initialize()
                    async with stdio_client(params("bob")) as (br, bw):
                        async with ClientSession(br, bw) as bob:
                            await bob.initialize()
                            async def names(client):
                                return {t.name for t in (await client.list_tools()).tools}
                            self.assertEqual(await names(alice), {"demo_status"})
                            self.assertEqual(await names(bob), {"demo_admin"})
                            self.assertFalse((await alice.call_tool("demo_status", {})).isError)
                            self.assertTrue((await alice.call_tool("demo_admin", {})).isError)
                            cli("select", "-principal", "alice", "-belt", "operator", "-expected", "1")
                            self.assertEqual(await names(alice), {"demo_other"})
                            self.assertTrue((await alice.call_tool("demo_status", {})).isError)
                            self.assertFalse((await alice.call_tool("demo_other", {})).isError)
                            self.assertEqual(await names(bob), {"demo_admin"})
                            cli("revoke", "-principal", "alice", "-expected", "2")
                            self.assertEqual(await names(alice), set())
                            self.assertTrue((await alice.call_tool("demo_other", {})).isError)
                            self.assertFalse((await bob.call_tool("demo_admin", {})).isError)


if __name__ == "__main__":
    unittest.main()
