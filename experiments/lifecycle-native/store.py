"""Disposable SQLite lifecycle fixture. Synthetic identities, no production authority."""
import sqlite3
from contextlib import closing


class Stale(ValueError):
    pass


def connect(path):
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.execute("PRAGMA foreign_keys=ON")
    return db


def initialize(path):
    with closing(connect(path)) as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL);
        CREATE TABLE capability (id TEXT PRIMARY KEY, active INTEGER NOT NULL CHECK(active IN (0,1)));
        CREATE TABLE membership (belt TEXT, cap TEXT REFERENCES capability(id), PRIMARY KEY(belt,cap));
        CREATE TABLE grant_record (principal TEXT, cap TEXT REFERENCES capability(id), PRIMARY KEY(principal,cap));
        CREATE TABLE event (generation INTEGER PRIMARY KEY, operation TEXT NOT NULL);
        INSERT INTO meta VALUES (1,1);
        INSERT INTO capability VALUES ('demo.status.v1',1),('demo.status.v2',1);
        INSERT INTO membership VALUES ('reader','demo.status.v1');
        INSERT INTO grant_record VALUES ('alice','demo.status.v1');
        INSERT INTO event VALUES (1,'seed');
        """)


def generation(path):
    with closing(connect(path)) as db:
        return db.execute("SELECT generation FROM meta WHERE id=1").fetchone()[0]


def allowed(path, principal, belt, cap):
    with closing(connect(path)) as db:
        return db.execute("""
        SELECT EXISTS(SELECT 1 FROM capability c
        JOIN membership m ON m.cap=c.id
        JOIN grant_record g ON g.cap=c.id
        WHERE c.id=? AND c.active=1 AND m.belt=? AND g.principal=?)
        """, (cap, belt, principal)).fetchone()[0] == 1


def change(path, expected, operation, cap, belt="reader", fail_before_commit=False):
    """Test-only trusted writer. Caller identity is deliberately outside this fixture."""
    with closing(connect(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            actual = db.execute("SELECT generation FROM meta WHERE id=1").fetchone()[0]
            if actual != expected:
                raise Stale("STALE")
            if not db.execute("SELECT 1 FROM capability WHERE id=?", (cap,)).fetchone():
                raise ValueError("MISSING")
            if operation == "retire":
                cursor = db.execute("UPDATE capability SET active=0 WHERE id=? AND active=1", (cap,))
            elif operation == "remove":
                cursor = db.execute("DELETE FROM membership WHERE belt=? AND cap=?", (belt, cap))
            elif operation == "add":
                if not db.execute("SELECT 1 FROM capability WHERE id=? AND active=1", (cap,)).fetchone():
                    raise ValueError("RETIRED")
                cursor = db.execute("INSERT OR IGNORE INTO membership VALUES (?,?)", (belt, cap))
            else:
                raise ValueError("UNKNOWN")
            if cursor.rowcount == 0:
                db.execute("COMMIT")
                return False
            db.execute("UPDATE meta SET generation=generation+1 WHERE id=1")
            db.execute("INSERT INTO event VALUES (?,?)", (actual+1, operation))
            if fail_before_commit:
                raise RuntimeError("INJECTED")
            db.execute("COMMIT")
            return True
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
