"""Public synthetic bootstrap projection. No live synchronization or identity issuer."""
import hashlib
import json


def tool_id(cap):
    # Include the immutable schema identity as well as the version.
    identity = [cap.source, cap.name, cap.version, cap.schema_digest]
    digest = hashlib.sha256(json.dumps(identity, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return cap.source + ".h_" + digest[:62]


def project(catalog, selections):
    """Build a fresh beltctl seed from a catalog snapshot and explicit selections.

    Controller generation starts at 1 independently of catalog generation.
    The caller must supply the catalog snapshot atomically. This fixture has no
    authority to change an existing controller or issue principal grants.
    """
    if catalog.generation < 1:
        raise ValueError("EMPTY_GENERATION")
    active = {k: v for k, v in catalog.records.items() if k not in catalog.retired}
    ids = {k: tool_id(v) for k, v in active.items()}
    if len(set(ids.values())) != len(ids):
        raise ValueError("IDENTITY_COLLISION")
    belts = {}
    for name, belt in sorted(catalog.belts.items()):
        if belt.retired:
            continue
        if catalog.history.get((name, belt.revision)) != belt:
            raise ValueError("MISSING_REVISION")
        # A retired capability is never projected, including from old belts.
        tools = sorted(ids[k] for k in belt.members if k in ids)
        if not tools:
            raise ValueError("EMPTY_BELT")
        belts[name] = {"version": belt.revision, "tools": tools}
    if len(belts) != 3:
        raise ValueError("BELT_COUNT")
    principals = {}
    for principal, selected in sorted(selections.items()):
        if selected not in belts:
            raise ValueError("INVALID_SELECTION")
        grants = catalog.grants.get(principal, ())
        principals[principal] = {"selected": selected, "revoked": False,
                                 "grants": sorted(ids[k] for k in grants if k in ids)}
    if not 2 <= len(principals) <= 8:
        raise ValueError("PRINCIPAL_COUNT")
    return {"schema": "g1-go-belt-controller/v1", "generation": 1,
            "belts": belts, "principals": principals}
