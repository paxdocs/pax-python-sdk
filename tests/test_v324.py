"""3.2.4: a passed root is used or the check fails; malformed input never raises; proof metadata
bound or reported; verify_chain requires the bound fields."""
import copy
import hashlib
import json
import pathlib

import pytest

from pax_api import fields_match_canonical, verify_chain, verify_event
from pax_api.audit import verify_event_hash, verify_merkle_proof

_FX = json.loads((pathlib.Path(__file__).parent / "fixtures" / "audit_seq_1953664.json").read_text())


def _pair():
    return copy.deepcopy(_FX["event"]), copy.deepcopy(_FX["proof"])


def _anchored(proof, **extra):
    b = proof["batch"]
    out = {"merkle_root": b["merkle_root"], "first_seq": b["first_seq"], "last_seq": b["last_seq"]}
    out.update(extra)
    return out


# ── a passed root is used, or the check fails ───────────────────────────────
def test_real_event_passes_with_and_without_root():
    ev, proof = _pair()
    r = verify_event(ev, proof)
    assert r["ok"] and r["root_source"] == "proof" and r["independent"] is False
    r = verify_event(ev, proof, root=proof["batch"]["merkle_root"])
    assert r["ok"] and r["independent"] is True
    r = verify_event(ev, proof, root=_anchored(proof, batch_num=proof["batch"]["batch_num"]))
    assert r["ok"] and r["independent"] is True and r["checks"]["batch_matches_anchor"] is True


@pytest.mark.parametrize(
    "bad_root",
    ["no-merkle-root", 12345, 73377, "", "ab" * 31, "zz" * 32, ["ab" * 32], True, 0, {}],
)
def test_unusable_root_fails_and_is_not_independent(bad_root):
    ev, proof = _pair()
    b = proof["batch"]
    # "no-merkle-root": an anchored batch with bounds but no merkle_root
    root = {"first_seq": b["first_seq"], "last_seq": b["last_seq"]} if bad_root == "no-merkle-root" else bad_root
    r = verify_event(ev, proof, root=root)
    assert r["ok"] is False, (bad_root, r)
    assert r["independent"] is False
    assert r["root_source"] == "provided"
    assert "root" in r["reason"]


def test_anchored_empty_merkle_root_fails():
    ev, proof = _pair()
    r = verify_event(ev, proof, root=_anchored(proof, merkle_root=""))
    assert r["ok"] is False and r["independent"] is False


def test_wrong_but_wellformed_root_is_still_checked():
    ev, proof = _pair()
    r = verify_event(ev, proof, root="0" * 64)
    assert r["ok"] is False and r["checks"]["merkle"] is False and r["independent"] is True


# ── malformed input never raises ────────────────────────────────────────────
def _deep_event(depth):
    canon = '{"seq": 1, "payload": ' + "[" * depth + "]" * depth + "}"
    prev = "0" * 64
    return {"seq": 1, "prev_event_hash": prev, "canonical": canon,
            "event_hash": hashlib.sha256((prev + canon).encode()).hexdigest()}


@pytest.mark.parametrize("depth", [65, 10000, 200000])
def test_deep_canonical_is_false_not_recursion_error(depth):
    e = _deep_event(depth)
    assert verify_event_hash(e) is False
    assert fields_match_canonical(e) is False
    assert verify_chain([e])["ok"] is False


def test_brackets_inside_strings_do_not_count_as_nesting():
    canon = '{"seq":1,"event_type":"t","payload":{"s":"' + "[" * 500 + '"}}'
    prev = "0" * 64
    e = {"seq": 1, "event_type": "t", "payload": {"s": "[" * 500}, "prev_event_hash": prev, "canonical": canon,
         "event_hash": hashlib.sha256((prev + canon).encode()).hexdigest()}
    assert verify_event_hash(e) is True
    assert fields_match_canonical(e) is True


@pytest.mark.parametrize(
    "mutate",
    [
        lambda ev, p: p.__setitem__("batch", "evil"),
        lambda ev, p: p.__setitem__("batch", ["x"]),
        lambda ev, p: p.__setitem__("batch", 7),
        lambda ev, p: p.__setitem__("merkle_proof", 123),
        lambda ev, p: p.__setitem__("merkle_proof", "ab" * 32),
        lambda ev, p: p.__setitem__("merkle_proof", {"a": 1}),
        lambda ev, p: p.__setitem__("merkle_proof", [None, 1]),
        lambda ev, p: p.__setitem__("seq", {"x": 1}),
        lambda ev, p: p.__setitem__("expected_proof_length", "3"),
        lambda ev, p: ev.__setitem__("canonical", 5),
        lambda ev, p: ev.__setitem__("payload", object()),
        lambda ev, p: ev.__setitem__("seq", [1]),
    ],
)
def test_malformed_proof_or_event_is_ok_false(mutate):
    ev, proof = _pair()
    mutate(ev, proof)
    r = verify_event(ev, proof)
    assert r["ok"] is False


@pytest.mark.parametrize("args", [(None, None), ("x", {}), ({}, "x"), ([], []), (5, 5)])
def test_non_object_event_or_proof_is_ok_false(args):
    r = verify_event(*args)
    assert r["ok"] is False and isinstance(r["reason"], str)


@pytest.mark.parametrize("arg", [None, 5, "abc", [1], {"canonical": []}])
def test_hash_and_fields_helpers_answer_false(arg):
    assert verify_event_hash(arg) is False
    assert fields_match_canonical(arg) is False


@pytest.mark.parametrize("events", [None, 5, "abc", {"seq": 1}, [None], [{"seq": "1"}], [{"seq": 1.0}], [5]])
def test_verify_chain_bad_input_is_ok_false(events):
    r = verify_chain(events)
    assert r["ok"] is False


def test_verify_merkle_proof_odd_inputs_are_false():
    ev, proof = _pair()
    leaf, root = ev["event_hash"], proof["batch"]["merkle_root"]
    assert verify_merkle_proof(leaf, root, proof["merkle_proof"], 2) is True
    assert verify_merkle_proof(leaf, root, 123, 2) is False  # type: ignore[arg-type]
    assert verify_merkle_proof(leaf, root, proof["merkle_proof"], "2") is False  # type: ignore[arg-type]
    assert verify_merkle_proof(leaf, root, proof["merkle_proof"], None) is False  # type: ignore[arg-type]


# ── proof metadata: bound where it can be, reported where it cannot ─────────
def test_untouched_proof_reports_unauthenticated_proof_fields():
    ev, proof = _pair()
    r = verify_event(ev, proof)
    assert r["ok"]
    assert r["checks"]["leaf_count_agrees"] is True
    assert r["unauthenticated_proof_fields"] == [
        "verify_algo", "verify_snippet",
        "batch.anchored_at_ms", "batch.anchor_target", "batch.anchor_ref", "batch.anchor_public_url",
        "batch.batch_num",
    ]


@pytest.mark.parametrize("bad", [999, 2, 4, "3", 3.0, True])
def test_leaf_count_must_match_the_bounds(bad):
    ev, proof = _pair()
    proof["leaf_count"] = bad
    r = verify_event(ev, proof)
    assert r["ok"] is False and r["checks"]["leaf_count_agrees"] is False


def test_absent_leaf_count_is_not_a_failure():
    ev, proof = _pair()
    del proof["leaf_count"]
    assert verify_event(ev, proof)["ok"]


def test_tampered_batch_num_without_anchor_is_reported():
    ev, proof = _pair()
    proof["batch"]["batch_num"] = 1
    r = verify_event(ev, proof)
    assert r["ok"]  # nothing commits to it without an anchor
    assert "batch.batch_num" in r["unauthenticated_proof_fields"]


@pytest.mark.parametrize("field", ["anchored_at_ms", "anchor_target"])
def test_tampered_anchor_metadata_is_reported(field):
    ev, proof = _pair()
    proof["batch"][field] = 1 if field == "anchored_at_ms" else "evil"
    r = verify_event(ev, proof)
    assert r["ok"] and ("batch." + field) in r["unauthenticated_proof_fields"]


def test_anchored_batch_num_is_checked():
    ev, proof = _pair()
    real = proof["batch"]["batch_num"]
    r = verify_event(ev, proof, root=_anchored(proof, batch_num=999999))
    assert r["ok"] is False and r["checks"]["batch_matches_anchor"] is False
    r = verify_event(ev, proof, root=_anchored(proof, batch_num=str(real)))
    assert r["ok"] is False and r["checks"]["batch_matches_anchor"] is False
    r = verify_event(ev, proof, root=_anchored(proof, batch_num=real))
    assert r["ok"] and "batch.batch_num" not in r["unauthenticated_proof_fields"]
    proof["batch"]["batch_num"] = real + 1
    r = verify_event(ev, proof, root=_anchored(proof, batch_num=real))
    assert r["ok"] is False and r["checks"]["batch_matches_anchor"] is False


def test_anchored_without_batch_num_leaves_it_reported():
    ev, proof = _pair()
    r = verify_event(ev, proof, root=_anchored(proof))
    assert r["ok"] and "batch.batch_num" in r["unauthenticated_proof_fields"]


# ── verify_chain requires the bound fields ──────────────────────────────────
def test_verify_chain_real_event_ok_and_deleted_payload_breaks():
    ev, _ = _pair()
    assert verify_chain([ev])["ok"] is True
    e = copy.deepcopy(ev)
    del e["payload"]
    r = verify_chain([e])
    assert r["ok"] is False and r["breaks"] == [{"seq": ev["seq"], "problem": "fields_mismatch"}]
    e = copy.deepcopy(ev)
    del e["created_at_ms"]
    assert verify_chain([e])["ok"] is False
