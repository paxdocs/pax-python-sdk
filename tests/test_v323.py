"""3.2.3: batch_seq / leaf_index bound to the position in the batch; unauthenticated fields reported."""
import copy
import json
import pathlib

import pytest

from pax_api import verify_event

_FX = json.loads((pathlib.Path(__file__).parent / "fixtures" / "audit_seq_1866215.json").read_text())


def _pair():
    return copy.deepcopy(_FX["event"]), copy.deepcopy(_FX["proof"])


def test_untouched_fixture_passes_and_names_unauthenticated_fields():
    ev, proof = _pair()
    r = verify_event(ev, proof)
    assert r["ok"], r
    assert r["checks"]["position_in_batch"] is True
    assert r["unauthenticated_fields"] == ["batch_id", "hash_recipe"]


@pytest.mark.parametrize("bad", [99, -1, "0", 0.0, True])
def test_batch_seq_must_be_the_position(bad):
    ev, proof = _pair()
    if ev["batch_seq"] == bad and not isinstance(bad, (str, float, bool)):
        bad = ev["batch_seq"] + 1
    ev["batch_seq"] = bad
    r = verify_event(ev, proof)
    assert not r["ok"]
    assert r["checks"]["position_in_batch"] is False


def test_leaf_index_must_be_the_position():
    ev, proof = _pair()
    proof["leaf_index"] = proof["leaf_index"] + 1
    r = verify_event(ev, proof)
    assert not r["ok"] and r["checks"]["position_in_batch"] is False


def test_absent_batch_seq_and_leaf_index_are_not_failures():
    ev, proof = _pair()
    del ev["batch_seq"]
    proof.pop("leaf_index")
    assert verify_event(ev, proof)["ok"]


def test_tampered_batch_id_is_reported_not_authenticated():
    ev, proof = _pair()
    ev["batch_id"] = "00000000-0000-0000-0000-000000000000"
    r = verify_event(ev, proof)
    # nothing verifiable commits to batch_id, so it cannot fail the check; it is named instead
    assert r["ok"]
    assert "batch_id" in r["unauthenticated_fields"]


def test_position_uses_anchored_bounds():
    ev, proof = _pair()
    b = proof["batch"]
    anchored = {"merkle_root": b["merkle_root"], "first_seq": b["first_seq"], "last_seq": b["last_seq"]}
    assert verify_event(ev, proof, anchored)["checks"]["position_in_batch"] is True
