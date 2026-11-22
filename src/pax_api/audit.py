"""Offline verification of the PAX public audit log.

Three checks, all local (no trust in the SDK transport needed):

1. Event hash — ``event_hash == sha256_hex(utf8(prev_event_hash + canonical))``
   where ``canonical`` is returned verbatim by ``GET /v1/audit/events/{seq}``.
2. Merkle inclusion — the leaf is the event's ``event_hash``; each level hashes
   the sorted pair of RAW 32-byte digests with SHA-256 (not keccak256, not the
   hex strings); an odd level duplicates its last node.
3. Proof length — a valid proof for a batch of ``n`` leaves has exactly
   ``expected_proof_length(n)`` siblings. Rejecting any other length stops an
   interior node from being presented as a leaf (second-preimage).

A root fetched from the same API proves only internal consistency. Compare
``merkle_root`` with the batch's external anchor (``GET /v1/audit/anchor/{n}``)
for an independent check.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

_HEX32 = re.compile(r"^[0-9a-fA-F]{64}$")


def _is_hex32(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX32.match(value))


def expected_proof_length(leaf_count: int) -> int:
    """Number of siblings in a valid proof for a batch of ``leaf_count`` leaves."""
    n = int(leaf_count)
    if n < 1:
        raise ValueError("leaf_count must be >= 1")
    depth = 0
    while n > 1:
        n = (n + 1) // 2
        depth += 1
    return depth


def verify_merkle_proof(leaf: str, root: str, proof: Sequence[str], expected_length: int) -> bool:
    """Verify a Merkle inclusion proof.

    Args:
        leaf: The event's ``event_hash`` (64 hex chars).
        root: The batch ``merkle_root`` (64 hex chars).
        proof: Sibling hashes, leaf level first (each 64 hex chars).
        expected_length: ``expected_proof_length(leaf_count)`` for the batch.
            Required: a proof of any other length is rejected.

    Returns:
        True only if every element is a 32-byte hex digest, the proof has
        exactly ``expected_length`` siblings, and it folds to ``root``.
    """
    if not (_is_hex32(leaf) and _is_hex32(root)):
        return False
    if isinstance(proof, (str, bytes)) or len(proof) != int(expected_length):
        return False
    if not all(_is_hex32(s) for s in proof):
        return False
    h = bytes.fromhex(leaf)
    for sibling in proof:
        s = bytes.fromhex(sibling)
        a, b = (h, s) if h <= s else (s, h)
        h = hashlib.sha256(a + b).digest()
    return h.hex() == root.lower()


def verify_event_hash(event: Mapping[str, Any]) -> bool:
    """Recompute ``event_hash`` from ``prev_event_hash`` + ``canonical``.

    ``event`` is the ``data`` object of ``GET /v1/audit/events/{seq}``. Also
    checks that the canonical string commits to the same ``seq``.
    """
    prev = event.get("prev_event_hash")
    canonical = event.get("canonical")
    expected = event.get("event_hash")
    if not (_is_hex32(prev) and _is_hex32(expected) and isinstance(canonical, str)):
        return False
    try:
        if int(json.loads(canonical).get("seq")) != int(event.get("seq")):  # type: ignore[arg-type]
            return False
    except (ValueError, TypeError, AttributeError):
        return False
    digest = hashlib.sha256((str(prev).lower() + canonical).encode("utf-8")).hexdigest()
    return digest == str(expected).lower()


def verify_event(event: Mapping[str, Any], proof: Mapping[str, Any], root: Optional[str] = None) -> Dict[str, Any]:
    """Run all three checks for one event.

    Args:
        event: ``data`` of ``GET /v1/audit/events/{seq}``.
        proof: ``data`` of ``GET /v1/audit/proof/{seq}``.
        root: Root to verify against. Defaults to ``proof["batch"]["merkle_root"]``;
            pass the externally anchored root for an independent check.

    Returns:
        ``{"ok": bool, "checks": {...}, "reason": str | None}``.
    """
    checks: Dict[str, bool] = {}
    batch = proof.get("batch") or {}
    seq: Any = event.get("seq")
    checks["event_hash"] = verify_event_hash(event)
    checks["same_event"] = (
        proof.get("seq") == seq and str(proof.get("event_hash", "")).lower() == str(event.get("event_hash", "")).lower()
    )
    try:
        first, last = int(batch["first_seq"]), int(batch["last_seq"])
        leaf_count = last - first + 1
        exp_len = expected_proof_length(leaf_count)
        checks["seq_in_batch"] = first <= int(seq) <= last
    except (KeyError, TypeError, ValueError):
        return {"ok": False, "checks": checks, "reason": "proof.batch is missing first_seq/last_seq"}
    server_len = proof.get("expected_proof_length")
    checks["server_length_agrees"] = server_len is None or int(server_len) == exp_len
    merkle_proof: List[str] = list(proof.get("merkle_proof") or [])
    checks["merkle"] = verify_merkle_proof(
        str(event.get("event_hash", "")), root or str(batch.get("merkle_root", "")), merkle_proof, exp_len
    )
    failed = [k for k, v in checks.items() if not v]
    return {
        "ok": not failed,
        "checks": checks,
        "leaf_count": leaf_count,
        "expected_proof_length": exp_len,
        "reason": ("failed: " + ", ".join(failed)) if failed else None,
    }
