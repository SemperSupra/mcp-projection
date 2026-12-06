#!/usr/bin/env python3
"""Disposable restart adapter. Final op.json is the entire source-owned effect."""
import argparse
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import signal
import stat
import textwrap
import threading
DONOR_BLOB = "b1f73b7099744c744ab407f2a0105c8ffe699cd7"
INITIAL = {"allowed": True, "generation": 1, "incarnation": "resource1"}

def load_donor(path):
    raw = path.read_bytes()
    digest = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if digest != DONOR_BLOB:
        raise ValueError("unexpected public donor")
    spec = importlib.util.spec_from_file_location("r24_fixture", path)
    donor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(donor)
    return donor

def strict_json(raw):
    def pairs(items):
        value = {}
        for key, entry in items:
            if key in value:
                raise ValueError("duplicate key")
            value[key] = entry
        return value
    def constant(_):
        raise ValueError("nonfinite value")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)

def owned_file(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 32768:
        raise ValueError("invalid custody")
    return path.read_bytes()

def fsync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def build(donor):
    source = textwrap.dedent(inspect.getsource(donor.Cell.execute))
    replacements = {
        '        temporary = self.directory / "effects" / (args["op"] + ".tmp")':
        '        self.cut("before-temp", args)\n        temporary = self.directory / "effects" / (args["op"] + ".tmp")',
        '        os.link(temporary, target)':
        '        self.cut("after-temp-fsync", args)\n        os.link(temporary, target)\n        self.cut("after-link", args)',
        '        return True, "CREATED"':
        '        self.cut("before-response", args)\n        return True, "CREATED"',
    }
    for old, new in replacements.items():
        if source.count(old) != 1:
            raise ValueError("donor instrumentation drift")
        source = source.replace(old, new)
    namespace = dict(vars(donor))
    exec(compile(source, "<exact-r24-execute-with-crash-hooks>", "exec"), namespace)
    instrumented = namespace["execute"]

    class ReopenedCell(donor.Cell):
        def __init__(self, directory, mode, crash):
            super().__init__(directory.parent)
            self.directory = directory
            self.case = directory.name
            self.mode = "serialized"
            self.treatment = mode
            self.crash = crash
            self.changed = threading.Condition()
            self.pair = None
            self.event("process_started", pid=os.getpid(), treatment=mode)
            if mode == "restored":
                try:
                    self.state = self.load_state()
                    self.event("authority_restored", state=dict(self.state))
                except (OSError, ValueError, TypeError):
                    self.state = {"allowed": False, "generation": 0, "incarnation": "unknown"}
                    self.event("authority_unknown")

        def load_state(self):
            state = strict_json(owned_file(self.directory / "state.json"))
            if not isinstance(state, dict) or set(state) != set(INITIAL):
                raise ValueError("invalid state fields")
            if type(state["allowed"]) is not bool or type(state["generation"]) is not int or state["generation"] < 1:
                raise ValueError("invalid authority")
            if state["incarnation"] not in ("resource1", "resource2"):
                raise ValueError("invalid incarnation")
            return state

        def persist(self):
            super().persist()
            if self.treatment == "restored":
                fsync_directory(self.directory)

        def cut(self, phase, args):
            if phase != self.crash:
                return
            self.event("crash_barrier", phase=phase, op=args["op"])
            marker = {"phase": phase, "op": args["op"], "pid": os.getpid()}
            with (self.directory / "crash-barrier.json").open("xb") as stream:
                stream.write(donor.canonical(marker))
                stream.flush()
                os.fsync(stream.fileno())
            os.kill(os.getpid(), signal.SIGSTOP)
            raise RuntimeError("crash barrier unexpectedly resumed")

        def control(self, args):
            if args.get("action") == "pair":
                self.pair = threading.Barrier(2, timeout=8)
                return {"ok": True}
            return super().control(args)

        def execute(self, args):
            if self.pair is not None:
                self.event("request_pair_arrival", op=args.get("op"))
                self.pair.wait()
                self.event("request_pair_release", op=args.get("op"))
            if self.treatment == "original-reopen":
                return instrumented(self, args)
            with self.lock:
                try:
                    self.state = self.load_state()
                except (OSError, ValueError, TypeError):
                    self.event("denied", outcome="HOLD_STATE")
                    return False, "HOLD_STATE"
                reason = self.check(args)
                if reason:
                    self.event("denied", outcome=reason)
                    return False, reason
                self.event("admitted", op=args["op"], binding=args, state=dict(self.state))
                target = self.directory / "effects" / (args["op"] + ".json")
                temporary = self.directory / "effects" / (args["op"] + ".tmp")
                data = donor.canonical(args)
                try:
                    target_exists = target.exists() or target.is_symlink()
                    temp_exists = temporary.exists() or temporary.is_symlink()
                    if target_exists:
                        prior = owned_file(target)
                        decoded = strict_json(prior)
                        if not isinstance(decoded, dict) or set(decoded) != donor.FIELDS or donor.canonical(decoded) != prior:
                            raise ValueError("malformed target identity")
                        if prior != data:
                            self.event("replay_checked", op=args["op"], outcome="CONFLICT")
                            return False, "CONFLICT"
                        if temp_exists:
                            if owned_file(temporary) != data:
                                raise ValueError("conflicting orphan")
                            temporary.unlink()
                            fsync_directory(self.directory / "effects")
                            self.event("orphan_removed", op=args["op"])
                        self.event("replay_checked", op=args["op"], outcome="REPLAY")
                        return True, "REPLAY"
                    if temp_exists:
                        if owned_file(temporary) != data:
                            raise ValueError("unbound orphan")
                        temporary.unlink()
                        fsync_directory(self.directory / "effects")
                        self.event("unpublished_temp_resumed", op=args["op"])
                except (OSError, ValueError, TypeError):
                    self.event("denied", outcome="HOLD_CUSTODY", op=args["op"])
                    return False, "HOLD_CUSTODY"
                self.cut("before-temp", args)
                with temporary.open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                self.cut("after-temp-fsync", args)
                os.link(temporary, target)
                fsync_directory(self.directory / "effects")
                self.cut("after-link", args)
                temporary.unlink()
                fsync_directory(self.directory / "effects")
                self.event("effect_published", op=args["op"], sha256=hashlib.sha256(data).hexdigest())
                self.cut("before-response", args)
                return True, "CREATED"

    class Handler(donor.Handler):
        def do_POST(self):
            try:
                super().do_POST()
            except OSError as error:
                self.output(500, {"error": type(error).__name__})

    return ReopenedCell, Handler, hashlib.sha256(source.encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--donor", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--mode", choices=("original-reopen", "restored"), required=True)
    parser.add_argument("--port", type=int, default=39102)
    parser.add_argument("--crash", choices=("none", "before-temp", "after-temp-fsync", "after-link", "before-response"), default="none")
    options = parser.parse_args()
    donor = load_donor(options.donor)
    Cell, Handler, baseline_sha = build(donor)
    server = donor.ThreadingHTTPServer(("127.0.0.1", options.port), Handler)
    server.cell = Cell(options.directory, options.mode, options.crash)
    print(json.dumps({"ready": True, "pid": os.getpid(), "baseline_instrumentation_sha256": baseline_sha}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
