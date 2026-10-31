"""Merkle inclusion verifier regression tests.

Live-published batch #36937 (4 leaves, seq 1216790..1216793) and its anchored
merkle_root. The verifier hashes the RAW 32-byte digests (sorted-pair SHA-256),
matching the publisher. Hashing the hex strings instead yields the wrong root
(the regression this suite guards against).
"""

import hashlib

from pax_api import PaxClient

ROOT = "d88ec39a9842420a17a3a1eb7b28ba38e0c65addfab659cfb1853a612bd2a81b"
LEAVES = [
    "d9d7ab1756d6701e32345df160edcd6fde2f391d92f77e80e9f89a848c06d15a",
    "95dbef5fabf638ff9f37bb8b90bfbf62767bad5f4cdd18fb98aaefa1b3d3056d",
    "1dd4ed233edb578e0edf9771ed34aaf66aea8a6c531e32e8aedd5f8a92a62378",
    "263ccaa0884b697a0e4cd5ff6078c92049440c95396a7f8cda538e6490b2b472",
]


def _hash_pair(a: str, b: str) -> str:
    A, B = bytes.fromhex(a), bytes.fromhex(b)
    x, y = (A, B) if A <= B else (B, A)
    return hashlib.sha256(x + y).hexdigest()


P01 = _hash_pair(LEAVES[0], LEAVES[1])
P23 = _hash_pair(LEAVES[2], LEAVES[3])
# sibling inclusion proof for each leaf index
PROOFS = [[LEAVES[1], P23], [LEAVES[0], P23], [LEAVES[3], P01], [LEAVES[2], P01]]


def test_raw_byte_sorted_pair_reconstructs_published_root() -> None:
    assert _hash_pair(P01, P23) == ROOT


def test_verify_merkle_proof_accepts_every_valid_leaf() -> None:
    for i, leaf in enumerate(LEAVES):
        assert PaxClient.verify_merkle_proof(leaf, ROOT, PROOFS[i]) is True


def test_rejects_tampered_leaf() -> None:
    bad = "e" + LEAVES[0][1:]
    assert PaxClient.verify_merkle_proof(bad, ROOT, PROOFS[0]) is False


def test_rejects_tampered_proof_path() -> None:
    bad_proof = [LEAVES[2], P23]  # wrong sibling
    assert PaxClient.verify_merkle_proof(LEAVES[0], ROOT, bad_proof) is False


def test_old_hex_string_hashing_does_not_match_root() -> None:
    # Pre-fix behaviour: concat hex strings and hash their ASCII bytes.
    h = LEAVES[0]
    for s in PROOFS[0]:
        a, b = (h, s) if h < s else (s, h)
        h = hashlib.sha256((a + b).encode("ascii")).hexdigest()
    assert h != ROOT
