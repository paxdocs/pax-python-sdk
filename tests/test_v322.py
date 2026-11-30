"""3.2.2: base URL query/fragment/credentials, integer audit getters, anchored batch, created_at_ms."""
import calendar
import hashlib
import json
import pathlib

import pytest

from pax_api import PaxClient, fields_match_canonical, verify_chain, verify_event
from pax_api.ws_client import _require_secure_ws

_FX = json.loads((pathlib.Path(__file__).parent / "fixtures" / "audit_seq_1866215.json").read_text())


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _ev(canonical, **fields):
    prev = "0" * 64
    e = {"prev_event_hash": prev, "canonical": canonical, "event_hash": _sha(prev + canonical)}
    e.update(fields)
    return e


@pytest.mark.parametrize("url", ["https://api.predictasiax.com/?x=", "https://api.predictasiax.com/#", "https://api.predictasiax.com?a=1"])
def test_base_url_refuses_query_or_fragment(url):
    with pytest.raises(ValueError, match="query or fragment"):
        PaxClient(base_url=url)


def test_base_url_ok_and_ipv6_loopback():
    assert PaxClient(base_url="https://api.predictasiax.com/v1").base_url == "https://api.predictasiax.com"
    assert PaxClient(base_url="http://[::1]:8080").base_url == "http://[::1]:8080"


def test_ws_url_refuses_credentials():
    with pytest.raises(ValueError, match="credentials"):
        _require_secure_ws("wss://u:p@predictasiax.com/ws")
    assert _require_secure_ws("wss://predictasiax.com/ws") == "wss://predictasiax.com/ws"


@pytest.mark.parametrize("bad", ["1/../../v1/keys/self", 1.5, -1, 0, True, "7", None])
def test_audit_getters_take_integers_only(bad):
    c = PaxClient()
    for fn in (c.audit_event, c.audit_proof):
        with pytest.raises(ValueError, match="integer"):
            fn(bad)


def test_audit_batch_and_anchor_from_zero():
    c = PaxClient()
    with pytest.raises(ValueError, match="integer"):
        c.audit_batch(-1)
    with pytest.raises(ValueError, match="integer"):
        c.audit_anchor("3")


_C = '{"seq":1,"event_type":"t","payload":{},"created_at":"2026-11-28T08:15:10.099374Z"}'
_MS = calendar.timegm((2026, 11, 28, 8, 15, 10, 0, 0, 0)) * 1000


def test_created_at_ms_is_bound_to_canonical():
    assert fields_match_canonical(_ev(_C, seq=1, created_at_ms=_MS + 99))
    assert not fields_match_canonical(_ev(_C, seq=1, created_at_ms=_MS + 100))
    assert not fields_match_canonical(_ev(_C, seq=1, created_at_ms=float(_MS + 99)))
    assert fields_match_canonical(_ev('{"seq":1,"created_at":"2026-11-28T16:15:10+08:00"}', seq=1, created_at_ms=_MS))
    assert not fields_match_canonical(_ev('{"seq":1}', seq=1, created_at_ms=1))


def test_require_all():
    e = _ev(_C, seq=1, payload={})
    assert fields_match_canonical(e)
    assert not fields_match_canonical(e, require_all=True)


def test_live_fixture_still_verifies():
    assert fields_match_canonical(_FX["event"], require_all=True)
    assert verify_event(_FX["event"], _FX["proof"])["ok"]


def test_verify_chain_flags_fields_mismatch():
    r = verify_chain([_ev('{"seq":1,"event_type":"t","payload":{"a":1}}', seq=1, payload={"a": 2})])
    assert not r["ok"]
    assert r["breaks"][0]["problem"] == "fields_mismatch"


def test_inverted_or_empty_batch_never_verifies():
    ev, proof = _FX["event"], _FX["proof"]
    for b in ({"first_seq": 5, "last_seq": 4}, {"first_seq": 0, "last_seq": 0},
              {"first_seq": "1", "last_seq": "9"}, {"first_seq": True, "last_seq": True}):
        r = verify_event(ev, dict(proof, batch=dict(proof["batch"], **b)))
        assert not r["ok"], b


def test_anchored_batch():
    ev, proof = _FX["event"], _FX["proof"]
    b = proof["batch"]
    anchored = {"merkle_root": b["merkle_root"], "first_seq": b["first_seq"], "last_seq": b["last_seq"]}
    r = verify_event(ev, proof, root=anchored)
    assert r["ok"] and r["independent"]
    lying = dict(proof, batch=dict(b, last_seq=b["last_seq"] + 1))
    r2 = verify_event(ev, lying, root=anchored)
    assert not r2["ok"] and r2["checks"]["batch_matches_anchor"] is False
    outside = dict(anchored, first_seq=ev["seq"] + 1, last_seq=ev["seq"] + 4)
    assert verify_event(ev, proof, root=outside)["checks"]["seq_in_batch"] is False


def test_malformed_expected_proof_length_does_not_raise():
    ev, proof = _FX["event"], _FX["proof"]
    r = verify_event(ev, dict(proof, expected_proof_length="x"))
    assert not r["ok"]
