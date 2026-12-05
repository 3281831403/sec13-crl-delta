"""Public smoke tests for CRL and delta CRL handling."""

from __future__ import annotations

import pytest

from crldelta import (
    STAGES,
    lookup,
    merge,
    parse_crl,
    parse_delta,
    profile,
    run_validation,
    scope,
)

NOW = 1_700_000_000
ISSUER = "ca-alpha"
BASE_NUMBER = 40
DELTA_NUMBER = 41


def entry(serial, reason="keyCompromise", date=NOW - 1500):
    return {"serial": serial, "reason": reason, "revocation_date": date}


def crl(
    issuer=ISSUER,
    crl_number=BASE_NUMBER,
    this_update=NOW - 1000,
    next_update=NOW + 600,
    entries=None,
):
    return {
        "issuer": issuer,
        "crl_number": crl_number,
        "this_update": this_update,
        "next_update": next_update,
        "entries": [] if entries is None else entries,
    }


def delta(
    issuer=ISSUER,
    crl_number=DELTA_NUMBER,
    base_number=BASE_NUMBER,
    this_update=NOW - 500,
    next_update=NOW + 600,
    entries=None,
):
    return {
        "issuer": issuer,
        "crl_number": crl_number,
        "base_number": base_number,
        "this_update": this_update,
        "next_update": next_update,
        "entries": [] if entries is None else entries,
    }


def chained(base_doc=None, delta_doc=None):
    merged = merge(parse_delta(parse_crl(crl() if base_doc is None else base_doc), delta() if delta_doc is None else delta_doc))
    return merged


def test_profile_and_base_rules():
    assert profile()["stages"] == list(STAGES)
    assert profile()["base_reasons"] == ["keyCompromise", "superseded"]
    parsed = parse_crl(crl(entries=[entry("00ff")]))
    assert parsed["state"] == "base" and parsed["stages"] == ["base"]
    assert "ff" in parsed["entries"] and "00ff" not in parsed["entries"]
    with pytest.raises(ValueError):
        parse_crl(crl(this_update=NOW, next_update=NOW))
    with pytest.raises(ValueError):
        parse_crl(crl(entries=[entry("aa", date=NOW + 1)]))
    with pytest.raises(ValueError):
        parse_crl(crl(entries=[entry("aa", reason="removeFromCRL")]))
    with pytest.raises(ValueError):
        parse_crl(crl(entries=[entry("aa"), entry("00aa")]))
    with pytest.raises(ValueError):
        profile("permissive")


def test_serial_canonicalization_and_lookup():
    state = scope(chained(crl(entries=[entry("00ff")]), delta()), "relaxed", NOW)
    verdict = lookup(state, "ff")
    assert verdict["state"] == "verdict" and verdict["stages"] == list(STAGES)
    assert verdict["status"] == "revoked" and verdict["reason"] == "keyCompromise"
    assert lookup(state, "0100")["status"] == "good"
    assert lookup(scope(chained(), "relaxed", NOW), "0000")["status"] == "good"


def test_delta_number_and_issuer_checks():
    base = parse_crl(crl())
    with pytest.raises(ValueError):
        merge(parse_delta(base, delta(crl_number=BASE_NUMBER)))
    with pytest.raises(ValueError):
        merge(parse_delta(base, delta(base_number=BASE_NUMBER - 1)))
    with pytest.raises(ValueError):
        merge(parse_delta(base, delta(base_number=BASE_NUMBER + 1)))
    with pytest.raises(ValueError):
        merge(parse_delta(base, delta(issuer="ca-beta")))
    assert merge(parse_delta(base, delta()))["state"] == "merged"
    assert merge(parse_delta(base, delta()))["crl_number"] == DELTA_NUMBER
    with pytest.raises(ValueError):
        merge(parse_delta(base, delta(this_update=NOW - 2000)))


def test_removal_entries_drop_serials():
    merged = merge(
        parse_delta(
            parse_crl(crl(entries=[entry("aa"), entry("bb")])),
            delta(entries=[entry("aa", reason="removeFromCRL", date=NOW - 700)]),
        )
    )
    assert "aa" not in merged["entries"] and "bb" in merged["entries"]
    assert merged["removed"] == ["aa"]
    state = scope(merged, "relaxed", NOW)
    assert lookup(state, "aa")["status"] == "good"
    assert lookup(state, "bb")["status"] == "revoked"


def test_scope_policy_and_pipeline():
    expired = crl(this_update=NOW - 2000, next_update=NOW - 100)
    fresh = delta(this_update=NOW - 50, next_update=NOW + 600)
    merged = merge(parse_delta(parse_crl(expired), fresh))
    assert scope(merged, "relaxed", NOW)["state"] == "scoped"
    with pytest.raises(ValueError):
        scope(merged, "strict", NOW)
    out = run_validation(crl(entries=[entry("cc")]), delta(), "cc", "relaxed", now=NOW)
    assert out["state"] == "verdict" and out["stages"] == list(STAGES)
    assert out["status"] == "revoked" and out["serial"] == "cc"
    assert out["crl_number"] == DELTA_NUMBER and out["issuer"] == ISSUER
    early = run_validation(crl(), delta(), "cc", "strict", now=NOW - 2000)
    assert early["stage"] == "scope" and early["stages"] == list(STAGES[:4])
    broken = run_validation(crl(), delta(issuer="ca-beta"), "cc", "relaxed", now=NOW)
    assert broken["stage"] == "merge" and broken["stages"] == list(STAGES[:3])
    malformed = run_validation(crl(this_update=NOW, next_update=NOW), delta(), "cc", "relaxed", now=NOW)
    assert malformed["stage"] == "base" and malformed["stages"] == ["base"]
