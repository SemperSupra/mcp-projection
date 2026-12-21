"""Fictional identity verifier and catalog administration contract tests."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "synthetic-capability-lifecycle"))
from model import Capability, Catalog, Rejected
from administration import Administration


class AdministrationTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.agent, self.belt_admin = object(), object(), object()
        identities = {self.owner: "owner", self.agent: "agent", self.belt_admin: "belt-admin"}
        self.catalog = Catalog({"owner": {"catalog"}, "belt-admin": {"belt"}},
                               {"agent": {("demo", "status", "v1")}})
        self.api = Administration(self.catalog, identities.get)
        self.cap = Capability("demo", "status", "v1", hashlib.sha256(b"demo").hexdigest())

    def test_unknown_identity_cannot_write(self):
        with self.assertRaisesRegex(Rejected, "UNAUTHENTICATED"):
            self.api.create(object(), 0, self.cap)
        self.assertEqual(self.catalog.generation, 0)

    def test_agent_grant_is_not_admin(self):
        with self.assertRaisesRegex(Rejected, "DENIED"):
            self.api.create(self.agent, 0, self.cap)
        self.assertEqual(self.catalog.generation, 0)

    def test_separate_administration_and_visibility(self):
        key = self.api.create(self.owner, 0, self.cap)
        with self.assertRaisesRegex(Rejected, "DENIED"):
            self.api.put_belt(self.owner, 1, "reader", {key})
        self.api.put_belt(self.belt_admin, 1, "reader", {key})
        self.assertEqual(self.catalog.visible("agent", "reader"), {key})
        self.api.retire(self.owner, 2, key)
        self.assertEqual(self.catalog.visible("agent", "reader"), set())

    def test_stale_write_preserves_state(self):
        self.api.create(self.owner, 0, self.cap)
        with self.assertRaisesRegex(Rejected, "STALE"):
            self.api.put_belt(self.belt_admin, 0, "reader", set())
        self.assertEqual(self.catalog.generation, 1)
        self.assertEqual(self.catalog.belts, {})

    def test_denial_precedes_generation_check(self):
        with self.assertRaisesRegex(Rejected, "DENIED"):
            self.api.delete_belt(self.agent, 99, "reader")


if __name__ == "__main__":
    unittest.main()
