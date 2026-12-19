import hashlib
import itertools
import unittest
from model import Belt, Capability, Catalog, Rejected


def cap(version="v1", source="demo"):
    return Capability(source, "status", version, hashlib.sha256(version.encode()).hexdigest())


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.key = ("demo", "status", "v1")
        self.c = Catalog({"catalog-owner": {"catalog"}, "belt-owner": {"belt"}},
                         {"reader": {self.key}})

    def test_create_read_and_immutable_version(self):
        key = self.c.create("catalog-owner", 0, cap())
        self.assertEqual(self.c.read(key), (cap(), False))
        with self.assertRaisesRegex(Rejected, "EXISTS"):
            self.c.create("catalog-owner", 1, cap())
        self.assertEqual(self.c.generation, 1)
        self.c.create("catalog-owner", 1, cap("v2"))
        self.assertEqual(self.c.read(key)[0], cap())

    def test_permission_separation(self):
        with self.assertRaisesRegex(Rejected, "DENIED"):
            self.c.create("belt-owner", 0, cap())
        self.c.create("catalog-owner", 0, cap())
        with self.assertRaisesRegex(Rejected, "DENIED"):
            self.c.put_belt("catalog-owner", 1, "demo", {self.key})
        with self.assertRaisesRegex(Rejected, "DENIED"):
            self.c.retire("reader", 1, self.key)

    def test_membership_is_not_a_grant(self):
        self.c.create("catalog-owner", 0, cap())
        self.c.put_belt("belt-owner", 1, "demo", {self.key})
        self.assertEqual(self.c.visible("reader", "demo"), {self.key})
        self.assertEqual(self.c.visible("stranger", "demo"), set())
        self.assertEqual(self.c.visible("reader", "missing"), set())

    def test_update_history_and_noop(self):
        self.c.create("catalog-owner", 0, cap())
        self.c.create("catalog-owner", 1, cap("v2"))
        self.c.put_belt("belt-owner", 2, "demo", {self.key})
        self.assertFalse(self.c.put_belt("belt-owner", 3, "demo", {self.key}))
        self.c.put_belt("belt-owner", 3, "demo", {("demo", "status", "v2")})
        self.assertEqual(self.c.history[("demo", 1)].members, {self.key})
        self.assertEqual(self.c.belts["demo"].revision, 2)
        self.assertEqual(self.c.visible("reader", "demo"), set())

    def test_retirement_immediately_removes_visibility(self):
        self.c.create("catalog-owner", 0, cap())
        self.c.put_belt("belt-owner", 1, "demo", {self.key})
        self.c.retire("catalog-owner", 2, self.key)
        self.assertEqual(self.c.visible("reader", "demo"), set())
        self.assertEqual(self.c.read(self.key), (cap(), True))
        self.assertFalse(self.c.retire("catalog-owner", 3, self.key))
        with self.assertRaisesRegex(Rejected, "UNAVAILABLE"):
            self.c.put_belt("belt-owner", 3, "other", {self.key})

    def test_belt_tombstone(self):
        self.c.create("catalog-owner", 0, cap())
        self.c.put_belt("belt-owner", 1, "demo", {self.key})
        self.c.delete_belt("belt-owner", 2, "demo")
        self.assertTrue(self.c.belts["demo"].retired)
        self.assertFalse(self.c.delete_belt("belt-owner", 3, "demo"))
        with self.assertRaisesRegex(Rejected, "RETIRED"):
            self.c.put_belt("belt-owner", 3, "demo", set())
        self.assertEqual(self.c.visible("reader", "demo"), set())

    def test_stale_writes_leave_state_unchanged(self):
        self.c.create("catalog-owner", 0, cap())
        with self.assertRaisesRegex(Rejected, "STALE"):
            self.c.put_belt("belt-owner", 0, "demo", {self.key})
        self.assertEqual(self.c.generation, 1)
        self.assertFalse(self.c.belts)

    def test_invalid_and_unknown_records(self):
        with self.assertRaisesRegex(Rejected, "INVALID"):
            self.c.create("catalog-owner", 0, Capability("../x", "status", "v1", "0"*64))
        with self.assertRaisesRegex(Rejected, "UNAVAILABLE"):
            self.c.put_belt("belt-owner", 0, "demo", {self.key})
        self.assertEqual(self.c.generation, 0)

    def test_source_identity_is_preserved(self):
        self.c.create("catalog-owner", 0, cap())
        other = self.c.create("catalog-owner", 1, cap(source="other"))
        self.c.put_belt("belt-owner", 2, "demo", {other})
        self.assertEqual(self.c.visible("reader", "demo"), set())

    def test_exhaustive_visibility_oracle(self):
        for member, granted, retired, deleted in itertools.product((False, True), repeat=4):
            c = Catalog({}, {"p": {self.key} if granted else set()})
            c.belts["b"] = Belt(1, frozenset({self.key} if member else set()), deleted)
            if retired:
                c.retired.add(self.key)
            self.assertEqual(bool(c.visible("p", "b")), member and granted and not retired and not deleted)


if __name__ == "__main__":
    unittest.main()
