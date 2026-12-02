"""Fail-closed cleanup evidence; mocked native engine, no production objects."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import activate

cell=activate.cell
PREFIX="tb-smoke-012345abcdef"


class FakeEngine:
    def __init__(self):
        self.containers={PREFIX+"-gateway":PREFIX,PREFIX+"-fixture":PREFIX,"unrelated":"other"}
        self.networks={PREFIX:PREFIX,"other-network":"other"}
        self.failed_inventory=set()
        self.fail_inspect=set()
        self.fail_remove=set()
        self.info_ok=True
        self.removed=[]
        self.calls=[]
    def __call__(self,argv,**kwargs):
        args=tuple(argv[1:])
        self.calls.append(args)
        def ok(out=""):return SimpleNamespace(returncode=0,stdout=out,stderr="")
        def fail():return SimpleNamespace(returncode=1,stdout="",stderr="synthetic failure")
        if args[0]=="info":return ok() if self.info_ok else fail()
        if args[:2]==("ps","-a"):
            return fail() if "containers" in self.failed_inventory else ok("".join(n+"\n" for n in self.containers))
        if args[:2]==("network","ls"):
            return fail() if "networks" in self.failed_inventory else ok("".join(n+"\n" for n in self.networks))
        if args[0]=="inspect" or args[:2]==("network","inspect"):
            name=args[-1]
            collection=self.networks if args[0]=="network" else self.containers
            if name in self.fail_inspect or name not in collection:return fail()
            return ok(collection[name]+"\n")
        if args[:2] in (("rm","-f"),("network","rm")):
            name=args[-1]
            if name in self.fail_remove:return fail()
            collection=self.networks if args[0]=="network" else self.containers
            if name not in collection:return fail()
            del collection[name]
            self.removed.append(name)
            return ok()
        raise AssertionError("unexpected engine command")


class CellCleanup(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/"cell.json").write_text(json.dumps({"engine":"docker","prefix":PREFIX}))
        self.auth=self.root/"auth-header"
        self.auth.write_text("synthetic lease token")
        self.engine=FakeEngine()

    def call(self,success=True):
        with patch.object(cell.sp,"run",side_effect=self.engine), contextlib.redirect_stdout(io.StringIO()):
            if success:cell.stop(self.root)
            else:
                with self.assertRaisesRegex(RuntimeError,"cleanup not verified"):cell.stop(self.root)
        self.assertFalse(self.auth.exists())
        return json.loads((self.root/"cleanup.json").read_text())

    def test_owned_objects_removed_unrelated_preserved(self):
        r=self.call()
        self.assertEqual(r["absent"],{"gateway":True,"fixture":True,"network":True})
        self.assertTrue(r["fixture_credentials_removed"])
        self.assertEqual(set(self.engine.removed),{PREFIX+"-gateway",PREFIX+"-fixture",PREFIX})
        self.assertEqual(self.engine.containers,{"unrelated":"other"})
        self.assertEqual(self.engine.networks,{"other-network":"other"})

    def test_inspect_failure_with_present_object_not_absence(self):
        self.engine.fail_inspect.add(PREFIX+"-gateway")
        r=self.call(False)
        self.assertIs(r["absent"]["gateway"],False)
        self.assertIn(PREFIX+"-gateway",self.engine.containers)

    def test_failed_inventory_is_unknown_even_if_info_succeeds(self):
        self.engine.failed_inventory.add("containers")
        r=self.call(False)
        self.assertTrue(r["engine_ready"])
        self.assertIsNone(r["absent"]["gateway"])
        self.assertIsNone(r["absent"]["fixture"])
        self.assertNotIn(PREFIX+"-gateway",self.engine.removed)

    def test_failed_network_inventory_is_unknown(self):
        self.engine.failed_inventory.add("networks")
        r=self.call(False)
        self.assertIsNone(r["absent"]["network"])
        self.assertNotIn(PREFIX,self.engine.removed)

    def test_unowned_same_name_not_removed(self):
        self.engine.containers[PREFIX+"-fixture"]="other"
        self.engine.networks[PREFIX]="other"
        r=self.call(False)
        self.assertFalse(r["absent"]["fixture"])
        self.assertFalse(r["absent"]["network"])
        self.assertNotIn(PREFIX+"-fixture",self.engine.removed)
        self.assertNotIn(PREFIX,self.engine.removed)

    def test_failed_removal_not_success(self):
        self.engine.fail_remove.add(PREFIX+"-fixture")
        r=self.call(False)
        self.assertFalse(r["absent"]["fixture"])

    def test_empty_successful_inventory_confirms_absence(self):
        self.engine.containers={}
        self.engine.networks={}
        r=self.call()
        self.assertTrue(all(v is True for v in r["absent"].values()))
        self.assertFalse(self.engine.removed)

    def test_engine_info_failure_cannot_pass(self):
        self.engine.info_ok=False
        r=self.call(False)
        self.assertFalse(r["engine_ready"])

    def test_malformed_inventory_not_absence(self):
        self.engine.containers["unexpected/name"]="other"
        r=self.call(False)
        self.assertIsNone(r["absent"]["gateway"])
        self.assertIsNone(r["absent"]["fixture"])

    def test_inventory_timeout_still_attempts_independent_cleanup(self):
        original=self.engine
        def fail_ps(argv,**kwargs):
            if tuple(argv[1:3])==("ps","-a"):raise subprocess.TimeoutExpired(argv,30)
            return original(argv,**kwargs)
        with patch.object(cell.sp,"run",side_effect=fail_ps), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError,"cleanup not verified"):cell.stop(self.root)
        r=json.loads((self.root/"cleanup.json").read_text())
        self.assertIsNone(r["absent"]["gateway"])
        self.assertTrue(r["absent"]["network"])
        self.assertFalse(self.auth.exists())

if __name__=="__main__":unittest.main(verbosity=2)
