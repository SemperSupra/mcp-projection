"""Fictional, in-memory lifecycle experiment. No MCP invocation or persistence."""
from dataclasses import dataclass
import re


class Rejected(ValueError):
    pass


@dataclass(frozen=True)
class Capability:
    source: str
    name: str
    version: str
    schema_digest: str


@dataclass(frozen=True)
class Belt:
    revision: int
    members: frozenset
    retired: bool = False


class Catalog:
    def __init__(self, administrators, grants):
        self.administrators = {k: frozenset(v) for k, v in administrators.items()}
        self.grants = {k: frozenset(v) for k, v in grants.items()}
        self.records = {}
        self.retired = set()
        self.belts = {}
        self.history = {}
        self.generation = 0

    def _check(self, actor, permission, expected):
        if permission not in self.administrators.get(actor, ()):
            raise Rejected("DENIED")
        if expected != self.generation:
            raise Rejected("STALE")

    def create(self, actor, expected, capability):
        self._check(actor, "catalog", expected)
        if not (all(re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", x)
                    for x in (capability.source, capability.name, capability.version))
                and re.fullmatch(r"[0-9a-f]{64}", capability.schema_digest)):
            raise Rejected("INVALID")
        key = (capability.source, capability.name, capability.version)
        if key in self.records:
            raise Rejected("EXISTS")
        self.records[key] = capability
        self.generation += 1
        return key

    def read(self, key):
        return self.records.get(key), key in self.retired

    def retire(self, actor, expected, key):
        self._check(actor, "catalog", expected)
        if key not in self.records:
            raise Rejected("MISSING")
        if key in self.retired:
            return False
        self.retired.add(key)
        self.generation += 1
        return True

    def put_belt(self, actor, expected, name, members):
        self._check(actor, "belt", expected)
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
            raise Rejected("INVALID")
        members = frozenset(members)
        if any(k not in self.records or k in self.retired for k in members):
            raise Rejected("UNAVAILABLE")
        old = self.belts.get(name)
        if old and old.retired:
            raise Rejected("RETIRED")
        if old and old.members == members:
            return False
        new = Belt(1 if old is None else old.revision + 1, members)
        self.belts[name] = new
        self.history[(name, new.revision)] = new
        self.generation += 1
        return True

    def delete_belt(self, actor, expected, name):
        self._check(actor, "belt", expected)
        old = self.belts.get(name)
        if old is None:
            raise Rejected("MISSING")
        if old.retired:
            return False
        new = Belt(old.revision + 1, frozenset(), True)
        self.belts[name] = new
        self.history[(name, new.revision)] = new
        self.generation += 1
        return True

    def visible(self, principal, name):
        belt = self.belts.get(name)
        if not belt or belt.retired:
            return frozenset()
        return (belt.members & self.grants.get(principal, frozenset())) - self.retired
