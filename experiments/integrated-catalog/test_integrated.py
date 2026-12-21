"""Public synthetic administration, controller and MCP integration."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

root = Path(__file__).resolve().parents[1]
for directory in ("synthetic-capability-lifecycle", "catalog-administration", "catalog-controller-bridge"):
    sys.path.insert(0, str(root / directory))
from model import Capability, Catalog, Rejected
from administration import Administration
from bridge import project, tool_id


@unittest.skipUnless(os.environ.get("BELTCTL"), "native controller requires BELTCTL")
class IntegratedTests(unittest.TestCase):
    def test_catalog_revision_reaches_mcp(self):
        asyncio.run(asyncio.wait_for(self.exercise(), timeout=60))

    async def exercise(self):
        owner, manager, agent = object(), object(), object()
        identities = {owner: "owner", manager: "manager", agent: "alice"}
        keys = [("demo", "status", v) for v in ("v1", "v2", "v3")]
        catalog = Catalog({"owner": {"catalog"}, "manager": {"belt"}},
                          {"alice": {keys[0], keys[1]}, "bob": {keys[2]}})
        admin = Administration(catalog, identities.get)
        caps = [Capability("demo", "status", v, hashlib.sha256(v.encode()).hexdigest())
                for v in ("v1", "v2", "v3")]
        for cap in caps:
            admin.create(owner, catalog.generation, cap)
        for belt, key in zip(("reader", "operator", "admin"), keys):
            admin.put_belt(manager, catalog.generation, belt, {key})
        selections = {"alice": "reader", "bob": "admin"}
        with self.assertRaisesRegex(Rejected, "DENIED"):
            admin.put_belt(agent, catalog.generation, "reader", {keys[1]})
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            state = str(directory / "state.json")
            seed = directory / "seed.json"
            seed.write_text(json.dumps(project(catalog, selections)))
            mapping = directory / "map.json"
            mapping.write_text(json.dumps(dict(zip(("demo_status", "demo_other", "demo_admin"),
                                                    (tool_id(c) for c in caps)))))
            controller = os.environ["BELTCTL"]
            def cli(op, *args):
                result = subprocess.run([controller, op, "-state", state, *args],
                                        capture_output=True, text=True, timeout=10, check=True)
                return json.loads(result.stdout)
            self.assertEqual(cli("init", "-seed", str(seed))["status"], "INITIALIZED")
            server = str(root / "controller-mcp" / "server.py")
            params = StdioServerParameters(command=sys.executable,
                args=[server, "--controller", controller, "--state", state,
                      "--principal", "alice", "--tool-map", str(mapping)])
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as client:
                    await client.initialize()
                    async def names():
                        return {t.name for t in (await client.list_tools()).tools}
                    self.assertEqual(await names(), {"demo_status"})
                    self.assertFalse((await client.call_tool("demo_status", {})).isError)
                    admin.retire(owner, catalog.generation, keys[0])
                    admin.put_belt(manager, catalog.generation, "reader", {keys[1]})
                    seed.write_text(json.dumps(project(catalog, selections)))
                    self.assertEqual(cli("catalog-sync", "-seed", str(seed), "-expected", "1")["status"], "COMMITTED")
                    self.assertEqual(await names(), {"demo_other"})
                    self.assertTrue((await client.call_tool("demo_status", {})).isError)
                    self.assertFalse((await client.call_tool("demo_other", {})).isError)
                    cli("revoke", "-principal", "alice", "-expected", "2")
                    self.assertEqual(await names(), set())
                    self.assertTrue((await client.call_tool("demo_other", {})).isError)


if __name__ == "__main__":
    unittest.main()
