"""3.2.1: canonical must have exactly one reading; fields match by type, not just value."""
import hashlib
import json
import pathlib

from pax_api import verify_chain, verify_event
from pax_api.audit import _fields_match_canonical, verify_event_hash

_FX = json.loads((pathlib.Path(__file__).parent / "fixtures" / "audit_seq_1866215.json").read_text())


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _ev(canonical, **fields):
    prev = "0" * 64
    e = {"prev_event_hash": prev, "canonical": canonical, "event_hash": _sha(prev + canonical)}
    e.update(fields)
    return e


# ── duplicate keys ───────────────────────────────────────────────────────────
def test_duplicate_top_level_key_rejected():
    c = '{"seq":5,"event_type":"t","payload":{"a":"1"},"seq":6}'
    e = _ev(c, seq=6, event_type="t", payload={"a": "1"})
    assert verify_event_hash(e) is False
    assert _fields_match_canonical(e) is False


def test_duplicate_nested_key_rejected():
    c = '{"seq":1,"event_type":"t","payload":{"fee":"1.00","fee":"9.99"}}'
    e = _ev(c, seq=1, event_type="t", payload={"fee": "9.99"})
    assert verify_event_hash(e) is False
    assert _fields_match_canonical(e) is False


def test_duplicate_key_breaks_chain():
    c = '{"seq":1,"seq":1,"event_type":"t","payload":{}}'
    r = verify_chain([_ev(c, seq=1)])
    assert r["ok"] is False and r["breaks"][0]["problem"] == "event_hash_invalid"


def test_nan_rejected():
    c = '{"seq":1,"event_type":"t","payload":{"x":NaN}}'
    assert _fields_match_canonical(_ev(c, seq=1, payload={"x": float("nan")})) is False


# ── type binding ─────────────────────────────────────────────────────────────
def test_top_level_numeric_string_not_equal_to_number():
    c = '{"seq":6,"event_type":"t","event_id":1234,"payload":{}}'
    assert _fields_match_canonical(_ev(c, seq=6, event_type="t", event_id="1234", payload={})) is False
    assert _fields_match_canonical(_ev(c, seq=6, event_type="t", event_id=1234, payload={})) is True


def test_canonical_string_never_matches_number():
    c = '{"seq":1,"event_type":"t","payload":{"amount":"10"}}'
    assert _fields_match_canonical(_ev(c, seq=1, payload={"amount": 10})) is False
    assert _fields_match_canonical(_ev(c, seq=1, payload={"amount": "10"})) is True


def test_payload_number_served_as_plain_decimal_string():
    c = '{"seq":1,"event_type":"t","payload":{"px":1716.73388210524519,"n":1234}}'
    assert _fields_match_canonical(_ev(c, seq=1, payload={"px": "1716.73388210524519", "n": 1234}))
    # exponent or other non-plain spellings of the same value are not accepted
    assert not _fields_match_canonical(_ev(c, seq=1, payload={"px": "1716.73388210524519", "n": "1.234e3"}))
    assert not _fields_match_canonical(_ev(c, seq=1, payload={"px": "1716.73388210524519", "n": " 1234"}))
    assert not _fields_match_canonical(_ev(c, seq=1, payload={"px": "1716.73388210524519", "n": "+1234"}))


def test_bool_is_not_number():
    c = '{"seq":1,"event_type":"t","payload":{"f":1}}'
    assert not _fields_match_canonical(_ev(c, seq=1, payload={"f": True}))


def test_extra_or_missing_payload_key_rejected():
    c = '{"seq":1,"event_type":"t","payload":{"a":1}}'
    assert not _fields_match_canonical(_ev(c, seq=1, payload={"a": 1, "b": 2}))
    assert not _fields_match_canonical(_ev(c, seq=1, payload={}))


def test_seq_string_rejected_by_event_hash():
    c = '{"seq":1,"event_type":"t","payload":{}}'
    assert verify_event_hash(_ev(c, seq=1)) is True
    assert verify_event_hash(_ev(c, seq="1")) is False


# ── a real published event still verifies ────────────────────────────────────
def test_live_fixture_still_verifies():
    fx = json.loads(json.dumps(_FX))
    r = verify_event(fx["event"], fx["proof"])
    assert r["ok"] is True, r


def test_live_events_2026_11_24_verify():
    for s in (1921876, 1921877):
        fx = json.loads((pathlib.Path(__file__).parent / "fixtures" / ("audit_seq_%d.json" % s)).read_text())
        r = verify_event(fx["event"], fx["proof"])
        assert r["ok"] is True, (s, r)
