"""Fault-injected sequencing, real filesystem; native subprocess/cell mocked."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import guard

class GuardFaults(unittest.TestCase):
    def exercise(self, faults=()):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in ("local-profile.yaml","local-control.key","health.url","proxy-info.json","auth-header","token-alpha.txt"):
                (root/name).write_text("synthetic")
            (root/"unowned.txt").write_text("preserve")
            prefix="tb-smoke-123456abcdef"
            state={"expires_at":100,"prefix":prefix}
            marker={"observed":100.1};calls=[]
            def run(args,**kw):
                name=args[-1].removeprefix(prefix+"-").removesuffix(".service")
                calls.append("stop_"+name)
                if "stop_"+name in faults:raise subprocess.TimeoutExpired(args,20)
            class Cell:
                def engine(self,state,*args):
                    calls.append("witness")
                    if "witness" in faults:raise RuntimeError("injected")
                    out=Path(args[-1])
                    if "invalid_witness" in faults:out.write_bytes(b"x"*(1048576+1))
                    else:out.write_bytes(b'{"synthetic":true}\n')
                def stop(self,root):
                    calls.append("cell")
                    if "cell" in faults:raise RuntimeError("injected")
                    (root/"cleanup.json").write_text(json.dumps({"engine_ready":True,"absent":{"gateway":True,"fixture":True,"network":True},"fixture_credentials_removed":True}))
            def load(*a):
                calls.append("load")
                if "load" in faults:raise ImportError("injected")
                return Cell()
            original=Path.unlink
            def unlink(p,*args,**kwargs):
                calls.append("unlink_"+p.name)
                if "unlink" in faults and p.name=="local-control.key":raise PermissionError("injected")
                return original(p,*args,**kwargs)
            with patch.object(guard.sp,"run",run),patch.object(guard,"load_module",load),patch.object(Path,"unlink",unlink):
                rc=guard.finish(root,state,prefix,"a"*64,marker,"pinned-cell")
            r=json.loads((root/"expiry-receipt.json").read_text())
            self.assertEqual([x for x in calls if x.startswith("stop_")],["stop_tunnel","stop_gateway","stop_fixture","stop_network"])
            self.assertEqual("cell" in calls,"load" not in faults)
            self.assertEqual("witness" in calls,not any(x in faults for x in ("load","stop_tunnel","stop_gateway")))
            self.assertIn("unlink_local-profile.yaml",calls);self.assertIn("unlink_tunnel.yaml",calls)
            self.assertEqual((root/"unowned.txt").read_text(),"preserve")
            self.assertFalse((root/"auth-header").exists())
            self.assertEqual((root/"local-control.key").exists(),"unlink" in faults)
            witness_ok=not any(x in faults for x in ("load","stop_tunnel","stop_gateway","witness","invalid_witness"))
            cleanup_ok=not any(x in faults for x in ("load","stop_tunnel","stop_gateway","stop_fixture","stop_network","cell","unlink"))
            self.assertEqual(r["witness_pass"],witness_ok);self.assertEqual(r["cleanup_pass"],cleanup_ok)
            self.assertEqual(r["credentials_absent"],"unlink" not in faults)
            self.assertEqual(rc,0 if witness_ok and cleanup_ok else 255)
            self.assertEqual(bool(r["errors"]),bool(faults))
    def test_nominal(self):self.exercise()
    def test_witness_error(self):self.exercise(("witness",))
    def test_invalid_witness(self):self.exercise(("invalid_witness",))
    def test_tunnel_stop_error(self):self.exercise(("stop_tunnel",))
    def test_gateway_stop_error(self):self.exercise(("stop_gateway",))
    def test_fixture_stop_error(self):self.exercise(("stop_fixture",))
    def test_network_stop_error(self):self.exercise(("stop_network",))
    def test_cell_error(self):self.exercise(("cell",))
    def test_module_error(self):self.exercise(("load",))
    def test_credential_error(self):self.exercise(("unlink",))
    def test_multiple_errors(self):self.exercise(("stop_tunnel","stop_fixture","cell","unlink"))

if __name__=="__main__":unittest.main()
