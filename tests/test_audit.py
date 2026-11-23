"""Audit verifier tests: Merkle proof, proof-length rule, event-hash recipe.

Batch #36937 (4 leaves) is a published batch; the fixture is live seq 1866215
(batch #60341, 18 leaves) captured from GET /v1/audit/events + /proof.
"""

import hashlib
import json
import pathlib

from pax_api import PaxClient, expected_proof_length, verify_event, verify_event_hash, verify_merkle_proof

ROOT = "d88ec39a9842420a17a3a1eb7b28ba38e0c65addfab659cfb1853a612bd2a81b"
LEAVES = [
    "d9d7ab1756d6701e32345df160edcd6fde2f391d92f77e80e9f89a848c06d15a",
    "95dbef5fabf638ff9f37bb8b90bfbf62767bad5f4cdd18fb98aaefa1b3d3056d",
    "1dd4ed233edb578e0edf9771ed34aaf66aea8a6c531e32e8aedd5f8a92a62378",
    "263ccaa0884b697a0e4cd5ff6078c92049440c95396a7f8cda538e6490b2b472",
]
FIXTURE = json.loads((pathlib.Path(__file__).parent / "fixtures" / "audit_seq_1866215.json").read_text())


def _hash_pair(a: str, b: str) -> str:
    A, B = bytes.fromhex(a), bytes.fromhex(b)
    x, y = (A, B) if A <= B else (B, A)
    return hashlib.sha256(x + y).hexdigest()


P01 = _hash_pair(LEAVES[0], LEAVES[1])
P23 = _hash_pair(LEAVES[2], LEAVES[3])
PROOFS = [[LEAVES[1], P23], [LEAVES[0], P23], [LEAVES[3], P01], [LEAVES[2], P01]]


def test_expected_proof_length() -> None:
    assert [expected_proof_length(n) for n in (1, 2, 3, 4, 5, 8, 9, 18)] == [0, 1, 2, 2, 3, 3, 4, 5]


def test_raw_byte_sorted_pair_reconstructs_published_root() -> None:
    assert _hash_pair(P01, P23) == ROOT


def test_accepts_every_valid_leaf() -> None:
    for i, leaf in enumerate(LEAVES):
        assert verify_merkle_proof(leaf, ROOT, PROOFS[i], 2) is True
        assert PaxClient.verify_merkle_proof(leaf, ROOT, PROOFS[i], expected_proof_length(4)) is True


def test_rejects_interior_node_presented_as_leaf() -> None:
    # Second-preimage: P01 folds to ROOT with the 1-element proof [P23],
    # but a 4-leaf batch needs 2 siblings, so the length rule rejects it.
    assert _hash_pair(P01, P23) == ROOT
    assert verify_merkle_proof(P01, ROOT, [P23], 2) is False


def test_rejects_wrong_length_and_non_digest_elements() -> None:
    assert verify_merkle_proof(LEAVES[0], ROOT, PROOFS[0] + [P01], 2) is False
    assert verify_merkle_proof(LEAVES[0], ROOT, [LEAVES[1], P23[:-2]], 2) is False
    assert verify_merkle_proof(LEAVES[0][:-2], ROOT, PROOFS[0], 2) is False
    assert verify_merkle_proof(LEAVES[0], ROOT, "".join(PROOFS[0]), 2) is False  # type: ignore[arg-type]


def test_rejects_tampered_leaf_and_path() -> None:
    assert verify_merkle_proof("e" + LEAVES[0][1:], ROOT, PROOFS[0], 2) is False
    assert verify_merkle_proof(LEAVES[0], ROOT, [LEAVES[2], P23], 2) is False


def test_hex_string_hashing_does_not_match_root() -> None:
    h = LEAVES[0]
    for s in PROOFS[0]:
        a, b = (h, s) if h < s else (s, h)
        h = hashlib.sha256((a + b).encode("ascii")).hexdigest()
    assert h != ROOT


def test_live_event_hash_recipe() -> None:
    ev = FIXTURE["event"]
    assert verify_event_hash(ev) is True
    assert hashlib.sha256((ev["prev_event_hash"] + ev["canonical"]).encode()).hexdigest() == ev["event_hash"]


def test_event_hash_rejects_tampering() -> None:
    ev = dict(FIXTURE["event"])
    ev["canonical"] = ev["canonical"].replace('"NO"', '"YES"')
    assert verify_event_hash(ev) is False
    ev2 = dict(FIXTURE["event"], seq=FIXTURE["event"]["seq"] + 1)
    assert verify_event_hash(ev2) is False


def test_live_full_verification() -> None:
    res = verify_event(FIXTURE["event"], FIXTURE["proof"])
    assert res["ok"] is True, res
    assert res["leaf_count"] == 18 and res["expected_proof_length"] == 5


def test_full_verification_rejects_truncated_proof_and_wrong_root() -> None:
    proof = dict(FIXTURE["proof"], merkle_proof=FIXTURE["proof"]["merkle_proof"][:-1])
    assert verify_event(FIXTURE["event"], proof)["ok"] is False
    assert verify_event(FIXTURE["event"], FIXTURE["proof"], root="0" * 64)["ok"] is False


# ── 3.0.1: served fields must equal what canonical commits to ───────────────
def test_tampered_payload_fails_binding():
    ev = json.loads(json.dumps(FIXTURE["event"]))
    ev["payload"]["result"] = "YES" if ev["payload"].get("result") != "YES" else "NO"
    res = verify_event(ev, FIXTURE["proof"])
    assert res["ok"] is False
    assert res["checks"]["event_hash"] is True
    assert res["checks"]["fields_match_canonical"] is False


def test_lossless_number_strings_still_bind():
    ev = json.loads(json.dumps(FIXTURE["event"]))
    canon = json.loads(ev["canonical"])
    for k, v in canon["payload"].items():
        if isinstance(v, float):
            ev["payload"][k] = repr(v)
    assert verify_event(ev, FIXTURE["proof"])["ok"] is True


def test_withheld_canonical_is_not_ok():
    ev = json.loads(json.dumps(FIXTURE["event"]))
    ev["canonical"] = None
    ev["canonical_withheld"] = True
    res = verify_event(ev, FIXTURE["proof"])
    assert res["ok"] is False and "withheld" in res["reason"]
    assert res["checks"]["merkle"] is True
