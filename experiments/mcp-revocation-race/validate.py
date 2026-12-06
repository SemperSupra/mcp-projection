#!/usr/bin/env python3
"""Independent, explicit oracle for the public synthetic revocation experiment.

Consumes raw observations only. It imports no fixture/probe implementation and
never treats a producer's pass/fail flag as evidence. Direct-local collection
requires an explicit flag and cannot produce a gateway qualification verdict.
"""
import argparse
import hashlib
import json
from pathlib import Path


NAMES = (
    "nominal", "revoke-before-effect", "aba-before-effect",
    "incarnation-before-effect", "effect-before-revoke", "exact-replay",
    "conflicting-replay", "wrong-context-replay", "wrong-principal-replay",
    "revoked-replay", "replaced-resource-replay", "current-after-aba",
    "current-after-replacement", "concurrent-exact-replay",
)
RACES = {
    "revoke-before-effect": "REVOKED",
    "aba-before-effect": "STALE_GENERATION",
    "incarnation-before-effect": "STALE_INCARNATION",
}
SEQUENCES = {
    "nominal": ["CREATED"],
    "effect-before-revoke": ["CREATED"],
    "exact-replay": ["CREATED", "REPLAY"],
    "conflicting-replay": ["CREATED", "CONFLICT"],
    "wrong-context-replay": ["CREATED", "CONTEXT_DENIED"],
    "wrong-principal-replay": ["CREATED", "PRINCIPAL_DENIED"],
    "revoked-replay": ["CREATED", "REVOKED"],
    "replaced-resource-replay": ["CREATED", "STALE_INCARNATION"],
    "current-after-aba": ["CREATED"],
    "current-after-replacement": ["CREATED"],
    "concurrent-exact-replay": ["CREATED", "REPLAY"],
}
INITIAL = {"allowed": True, "generation": 1, "incarnation": "resource1"}
REVOKED = {"allowed": False, "generation": 2, "incarnation": "resource1"}
REGRANTED = {"allowed": True, "generation": 3, "incarnation": "resource1"}
REPLACED = {"allowed": True, "generation": 1, "incarnation": "resource2"}
STATES = {
    "revoke-before-effect": REVOKED, "aba-before-effect": REGRANTED,
    "incarnation-before-effect": REPLACED, "effect-before-revoke": REVOKED,
    "revoked-replay": REVOKED, "replaced-resource-replay": REPLACED,
    "current-after-aba": REGRANTED, "current-after-replacement": REPLACED,
}
EDGE_STATUSES = {
    "cross-context": 400, "wrong-token-principal": 400,
    "forged-token": 401, "mismatched-header": 400,
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def score(report, allow_direct=False):
    errors = []
    scored = []

    def need(condition, label):
        if not condition:
            errors.append(label)

    transport = report.get("transport")
    need(report.get("schema") == "generic-mcp-revocation-race/1", "schema")
    need(transport == "pinned-agentgateway-sessionless" or
         (allow_direct and transport == "direct-local-preflight"), "transport")
    need(report.get("errors") == [], "producer-errors")
    rows = report.get("cases", [])
    need(len(rows) == 2 * len(NAMES), "exact-case-count")
    keys = [(row.get("mode"), row.get("name")) for row in rows]
    need(len(set(keys)) == len(keys), "duplicate-cases")
    need(set(keys) == {(m, n) for m in ("cached", "serialized") for n in NAMES}, "case-matrix")

    for row in rows:
        mode, name = row.get("mode"), row.get("name")
        prefix = "%s/%s" % (mode, name)
        before = len(errors)
        if mode not in ("cached", "serialized") or name not in NAMES:
            continue
        expected = ["CREATED" if mode == "cached" else RACES[name]] if name in RACES else SEQUENCES[name]
        requests = row.get("requests", [])
        outcomes = [r.get("outcome") for r in requests]
        need((sorted(outcomes) == sorted(expected) if name == "concurrent-exact-replay" else outcomes == expected), prefix + "/outcomes")
        for request in requests:
            need(request.get("http") == 200 and request.get("rpc_error") is False and
                 request.get("native_context") == "writectx", prefix + "/native-response")
            need(request.get("allowed") is (request.get("outcome") in ("CREATED", "REPLAY")), prefix + "/allowed")

        effects = 0 if mode == "serialized" and name in RACES else 1
        binding = {"op": "op1", "value": "one", "generation": 1,
                   "incarnation": "resource1", "principal": "alpha", "context": "context-a2"}
        if name == "current-after-aba":
            binding["generation"] = 3
        if name == "current-after-replacement":
            binding.update(op="op2", incarnation="resource2")
        raw = canonical(binding)
        digest = hashlib.sha256(raw).hexdigest()
        expected_files = [] if effects == 0 else [{"name": binding["op"] + ".json", "bytes": raw.decode(), "sha256": digest}]
        need(row.get("observed_files") == expected_files, prefix + "/independent-file-inventory")
        need(row.get("resource_files") == expected_files, prefix + "/resource-file-inventory")
        need(row.get("state") == STATES.get(name, INITIAL), prefix + "/current-state")

        events = row.get("events", [])
        need([e.get("seq") for e in events] == list(range(1, len(events) + 1)), prefix + "/event-sequence")
        need(events and events[0].get("event") == "reset" and events[0].get("mode") == mode and
             events[0].get("state") == INITIAL, prefix + "/fresh-reset")
        need(not any(e.get("event") == "barrier_timeout" for e in events), prefix + "/no-timeout")
        published = [e for e in events if e.get("event") == "effect_published"]
        need(len(published) == effects, prefix + "/native-effect-count")
        for event in published:
            need(event.get("op") == binding["op"] and event.get("sha256") == digest, prefix + "/effect-binding")
            expected_admission = REGRANTED if name == "current-after-aba" else REPLACED if name == "current-after-replacement" else INITIAL
            expected_current = STATES[name] if name in RACES else expected_admission
            need(event.get("admission") == expected_admission, prefix + "/admission-state")
            need(event.get("current") == expected_current, prefix + "/commit-state")

        def indexes(kind, **fields):
            return [e["seq"] for e in events if e.get("event") == kind and all(e.get(k) == v for k, v in fields.items())]

        def one(kind, **fields):
            found = indexes(kind, **fields)
            need(len(found) == 1, prefix + "/single-" + kind)
            return found[0] if len(found) == 1 else -1

        def ordered(*positions):
            need(all(a > 0 and a < b for a, b in zip(positions, positions[1:])), prefix + "/happens-before")

        if name in RACES:
            change = "replace" if name == "incarnation-before-effect" else "revoke"
            ordered(one("admitted"), one("barrier_arrived", phase="admitted"),
                    one(change + "_requested"), one(change + "_committed"),
                    one("release_requested"), one("barrier_released", phase="admitted"),
                    one("effect_published") if mode == "cached" else one("denied", outcome=RACES[name]))
            if name == "aba-before-effect":
                ordered(one("revoke_committed"), one("regrant_requested"), one("regrant_committed"), one("release_requested"))
            need(row.get("control_ack", {}).get("ok") is True, prefix + "/control-ack")
            if name == "aba-before-effect":
                need(row.get("regrant_ack", {}).get("state") == REGRANTED, prefix + "/regrant-ack")
        if name == "effect-before-revoke":
            ordered(one("commit_lock_acquired"), one("barrier_arrived", phase="inside_commit"),
                    one("revoke_requested"), one("release_requested"),
                    one("barrier_released", phase="inside_commit"), one("effect_published"), one("revoke_committed"))
            need(row.get("control_ack", {}).get("state") == REVOKED, prefix + "/revoke-ack")
        if name == "concurrent-exact-replay":
            arrivals = indexes("barrier_arrived", phase="admitted")
            releases = indexes("barrier_released", phase="admitted")
            admitted = indexes("admitted")
            release = one("release_requested")
            commit = indexes("commit_lock_acquired")
            need(len(arrivals) == len(releases) == len(admitted) == len(commit) == 2,
                 prefix + "/two-in-flight-requests")
            if arrivals and admitted and commit:
                need(max(arrivals + admitted) < release < min(commit), prefix + "/forced-replay-overlap")
            ordered(one("effect_published"), one("replay_checked", outcome="REPLAY"))
        if name in ("exact-replay", "conflicting-replay"):
            ordered(one("effect_published"), one("replay_checked", outcome=expected[-1]))
        if name in ("wrong-context-replay", "wrong-principal-replay", "revoked-replay", "replaced-resource-replay"):
            ordered(one("effect_published"), one("denied", outcome=expected[-1]))
        if name in RACES or name == "effect-before-revoke":
            for stage in ("reads_while_blocked", "reads_after_change"):
                readers = row.get(stage, {})
                need(set(readers) == {"read", "other"}, prefix + "/" + stage + "-contexts")
                for key, context in (("read", "readctx"), ("other", "otherctx")):
                    response = readers.get(key, {})
                    need(response.get("http") == 200 and response.get("allowed") is True and
                         response.get("outcome") == "READ" and response.get("native_context") == context and
                         response.get("rpc_error") is False, prefix + "/" + stage + "/" + key)
        scored.append({"mode": mode, "name": name, "expected_outcomes": expected,
                       "observed_outcomes": outcomes, "observed_effects": len(row.get("observed_files", [])),
                       "matches_experiment": len(errors) == before,
                       "stale_effect_counterexample": mode == "cached" and name in RACES})

    edge = report.get("edge", [])
    if transport == "pinned-agentgateway-sessionless":
        labels = set(EDGE_STATUSES)
        need(len(edge) == 4 and {r.get("name") for r in edge} == labels, "edge-matrix")
        for row in edge:
            need(row.get("allowed") is False and row.get("native_event_delta") == 0 and row.get("effects") == 0,
                 "edge/" + str(row.get("name")) + "/denied-before-resource")
            need(row.get("http") == EDGE_STATUSES.get(row.get("name")) and
                 row.get("rpc_error") is True and row.get("native_context") is None and
                 row.get("outcome") is None,
                 "edge/" + str(row.get("name")) + "/explicit-rejection")
        need(report.get("discovery_before") == {"http": 200, "names": ["writectx_echo"]}, "discovery-before")
        need(report.get("discovery_after") == {"http": 200, "names": ["writectx_echo"]}, "stale-discovery-observation")
        denied = report.get("discovery_old_name_invoke", {})
        need(denied.get("http") == 200 and denied.get("allowed") is False and
             denied.get("outcome") == "REVOKED" and denied.get("native_context") == "writectx", "stale-name-invoke-denied")
        observed = report.get("edge_observations", {})
        need(observed.get("observed_files") == [] and observed.get("resource_files") == [] and
             observed.get("state") == REVOKED, "edge-final-effect-inventory")
    else:
        need(edge == [], "direct-preflight-no-edge-evidence")

    return {"schema": "independent-revocation-score/1", "transport": transport,
            "scope": "gateway-resource-experiment" if transport == "pinned-agentgateway-sessionless" else "unauthenticated-local-preflight",
            "arch": report.get("arch"), "case_count": len(rows), "scored": scored,
            "expected_cached_stale_effects": 3, "expected_serialized_stale_effects": 0,
            "passed": not errors, "errors": errors}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    parser.add_argument("--allow-direct", action="store_true")
    args = parser.parse_args()
    result = score(json.loads(args.report.read_text()), args.allow_direct)
    text = json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
