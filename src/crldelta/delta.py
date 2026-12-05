"""CRL delta handling: base numbers, removal entries, merge and scope."""

from __future__ import annotations

ERROR = "invalid crl delta"
STAGES = ("base", "delta", "merge", "scope", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
REASONS = ("keyCompromise", "superseded", "removeFromCRL")
BASE_REASONS = ("keyCompromise", "superseded")
REMOVE = "removeFromCRL"
HEX = frozenset("0123456789abcdef")
MAX_SERIAL = 40
MAX_ENTRIES = 200
MAX_NUMBER = 10**6


def _text(value, limit=None):
    """A non-empty printable ASCII identifier."""
    if not isinstance(value, str) or not value:
        raise ValueError(ERROR)
    if not all(0x20 <= ord(char) <= 0x7E for char in value):
        raise ValueError(ERROR)
    if limit is not None and len(value) > limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high=None):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if value < low:
        raise ValueError(ERROR)
    if high is not None and value > high:
        raise ValueError(ERROR)
    return value


def _serial(value):
    """Validate a serial and return its canonical form."""
    text = _text(value, MAX_SERIAL)
    if any(char not in HEX for char in text):
        raise ValueError(ERROR)
    normalized = text.lstrip("0")
    return normalized if normalized else "0"


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the CRL budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "base_reasons": list(BASE_REASONS),
        "reasons": list(REASONS),
        "max_entries": MAX_ENTRIES,
    }


def _entries(raw, allowed, this_update):
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise ValueError(ERROR)
    entries = {}
    for item in raw:
        if not isinstance(item, dict) or set(item) != {
            "serial",
            "reason",
            "revocation_date",
        }:
            raise ValueError(ERROR)
        serial = _serial(item["serial"])
        reason = item["reason"]
        if not isinstance(reason, str) or reason not in allowed:
            raise ValueError(ERROR)
        date = _count(item["revocation_date"], 0)
        if date > this_update:
            raise ValueError(ERROR)
        if serial in entries:
            raise ValueError(ERROR)
        entries[serial] = {"reason": reason, "revocation_date": date}
    return entries


def parse_crl(document):
    """Validate a complete CRL and canonicalize its entries."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {
        "issuer",
        "crl_number",
        "this_update",
        "next_update",
        "entries",
    }:
        raise ValueError(ERROR)
    issuer = _text(document["issuer"])
    crl_number = _count(document["crl_number"], 0, MAX_NUMBER)
    this_update = _count(document["this_update"], 1)
    next_update = _count(document["next_update"], 1)
    if next_update <= this_update:
        raise ValueError(ERROR)
    entries = _entries(document["entries"], BASE_REASONS, this_update)
    return {
        "state": "base",
        "stage": "base",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "crl_number": crl_number,
        "this_update": this_update,
        "next_update": next_update,
        "base_next": next_update,
        "entries": entries,
        "removed": [],
    }


def parse_delta(state, document):
    """Validate a delta CRL that claims to extend the parsed base."""
    if state.get("state") != "base":
        return state
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {
        "issuer",
        "crl_number",
        "base_number",
        "this_update",
        "next_update",
        "entries",
    }:
        raise ValueError(ERROR)
    issuer = _text(document["issuer"])
    crl_number = _count(document["crl_number"], 0, MAX_NUMBER)
    base_number = _count(document["base_number"], 0, MAX_NUMBER)
    this_update = _count(document["this_update"], 1)
    next_update = _count(document["next_update"], 1)
    if next_update <= this_update:
        raise ValueError(ERROR)
    entries = _entries(document["entries"], REASONS, this_update)
    out = dict(state)
    out["state"] = "delta"
    out["stage"] = "delta"
    out["stages"] = list(STAGES[:2])
    out["delta"] = {
        "issuer": issuer,
        "crl_number": crl_number,
        "base_number": base_number,
        "this_update": this_update,
        "next_update": next_update,
        "entries": entries,
    }
    return out


def merge(state):
    """Merge the delta entries into the base and drop removed serials."""
    if state.get("state") != "delta":
        return state
    delta = state["delta"]
    if delta["issuer"] != state["issuer"]:
        raise ValueError(ERROR)
    if delta["base_number"] != state["crl_number"]:
        raise ValueError(ERROR)
    if delta["crl_number"] <= state["crl_number"]:
        raise ValueError(ERROR)
    if delta["this_update"] < state["this_update"]:
        raise ValueError(ERROR)
    entries = dict(state["entries"])
    removed = list(state["removed"])
    for serial, entry in delta["entries"].items():
        if entry["reason"] == REMOVE:
            entries.pop(serial, None)
            removed.append(serial)
        else:
            entries[serial] = {
                "reason": entry["reason"],
                "revocation_date": entry["revocation_date"],
            }
    out = dict(state)
    out["state"] = "merged"
    out["stage"] = "merge"
    out["stages"] = list(STAGES[:3])
    out["entries"] = entries
    out["removed"] = removed
    out["crl_number"] = delta["crl_number"]
    out["this_update"] = delta["this_update"]
    out["next_update"] = delta["next_update"]
    return out


def scope(state, policy=DEFAULT_POLICY, now=0):
    """Check that the merged view is still inside its validity scope."""
    if state.get("state") != "merged":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    now = _count(now, 0)
    if not state["this_update"] <= now <= state["next_update"]:
        raise ValueError(ERROR)
    if policy == "strict" and now > state["base_next"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "scoped"
    out["stage"] = "scope"
    out["stages"] = list(STAGES[:4])
    out["policy"] = policy
    out["now"] = now
    return out


def lookup(state, serial):
    """Report the merged status of one serial number."""
    if state.get("state") != "scoped":
        return state
    key = _serial(serial)
    out = dict(state)
    out["state"] = "verdict"
    out["stage"] = "verdict"
    out["stages"] = list(STAGES)
    out["serial"] = key
    entry = state["entries"].get(key)
    if entry is None:
        out["status"] = "good"
        out["reason"] = ""
    else:
        out["status"] = "revoked"
        out["reason"] = entry["reason"]
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "issuer": "",
        "serial": "",
        "status": "",
        "reason_code": "",
        "crl_number": 0,
        "policy": "",
    }


def run_validation(base_document, delta_document, serial, policy=DEFAULT_POLICY, now=0):
    """Walk base, delta, merge, scope and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        base = parse_crl(base_document)
    except ValueError:
        return _reject("base", "malformed_base")
    try:
        delta = parse_delta(base, delta_document)
    except ValueError:
        return _reject("delta", "malformed_delta")
    try:
        merged = merge(delta)
    except ValueError:
        return _reject("merge", "delta_rejected")
    try:
        scoped = scope(merged, policy, now)
    except ValueError:
        return _reject("scope", "out_of_scope")
    try:
        verdict = lookup(scoped, serial)
    except ValueError:
        return _reject("verdict", "malformed_serial")
    return {
        "state": "verdict",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "issuer": verdict["issuer"],
        "serial": verdict["serial"],
        "status": verdict["status"],
        "reason_code": verdict["reason"],
        "crl_number": verdict["crl_number"],
        "policy": policy,
    }
