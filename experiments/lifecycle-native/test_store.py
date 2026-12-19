import concurrent.futures
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
import store


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "state.db")
        store.initialize(self.path)

    def test_persistence_and_retirement(self):
        self.assertTrue(store.allowed(self.path, "alice", "reader", "demo.status.v1"))
        self.assertFalse(store.allowed(self.path, "bob", "reader", "demo.status.v1"))
        store.change(self.path, 1, "retire", "demo.status.v1")
        self.assertFalse(store.allowed(self.path, "alice", "reader", "demo.status.v1"))
        self.assertEqual(store.generation(self.path), 2)
        with self.assertRaisesRegex(ValueError, "RETIRED"):
            store.change(self.path, 2, "add", "demo.status.v1")

    def test_atomic_rollback_and_reopen(self):
        with self.assertRaisesRegex(RuntimeError, "INJECTED"):
            store.change(self.path, 1, "remove", "demo.status.v1", fail_before_commit=True)
        self.assertEqual(store.generation(self.path), 1)
        self.assertTrue(store.allowed(self.path, "alice", "reader", "demo.status.v1"))
        with closing(store.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM event").fetchone()[0], 1)

    def test_concurrent_compare_and_swap(self):
        barrier = threading.Barrier(2)
        def writer(op):
            barrier.wait(timeout=5)
            try:
                return "committed" if store.change(self.path, 1, op, "demo.status.v1") else "noop"
            except store.Stale:
                return "stale"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(writer, ("remove", "retire")))
        self.assertCountEqual(result, ["committed", "stale"])
        self.assertEqual(store.generation(self.path), 2)
        with closing(store.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM event").fetchone()[0], 2)

    def test_noop_and_unknown(self):
        self.assertFalse(store.change(self.path, 1, "add", "demo.status.v1"))
        with self.assertRaisesRegex(ValueError, "MISSING"):
            store.change(self.path, 1, "add", "unknown")
        self.assertEqual(store.generation(self.path), 1)

    def test_grant_and_membership_are_independent(self):
        store.change(self.path, 1, "add", "demo.status.v2")
        self.assertFalse(store.allowed(self.path, "alice", "reader", "demo.status.v2"))
        store.change(self.path, 2, "remove", "demo.status.v1")
        self.assertFalse(store.allowed(self.path, "alice", "reader", "demo.status.v1"))


if __name__ == "__main__":
    unittest.main()
