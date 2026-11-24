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
from decimal import Decimal, InvalidOperation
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


_BOUND_FIELDS = ("seq", "event_type", "payload", "event_id", "emitter", "schema_version", "idempotency_key")


def _fields_match_canonical(event: Mapping[str, Any]) -> bool:
    """True when every bound top-level field equals its value inside ``canonical``."""
    canonical = event.get("canonical")
    if not isinstance(canonical, str):
        return False
    try:
        c = json.loads(canonical, parse_float=Decimal, parse_int=Decimal)
    except ValueError:
        return False
    if not isinstance(c, dict):
        return False
    for f in _BOUND_FIELDS:
        if f not in event:
            continue
        if f not in c or _norm(c[f]) != _norm(event[f]):
            return False
    return True


def _norm(v: Any) -> Any:
    """Value-equality form: numbers compare by exact decimal value.

    The API serves numbers that exceed double precision as decimal strings (lossless),
    while ``canonical`` keeps them as JSON numbers, so ``"1716.7338821052451"`` and
    ``1716.7338821052451`` are the same value. Everything else compares exactly.
    """
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, Decimal):
        return ("n", v.normalize())
    if isinstance(v, (int, float)):
        return ("n", Decimal(repr(v)).normalize())
    if isinstance(v, str):
        try:
            d = Decimal(v)
            if d.is_finite():
                return ("n", d.normalize())
        except (InvalidOperation, ValueError):
            pass
        return ("s", v)
    if isinstance(v, Mapping):
        return {str(k): _norm(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_norm(x) for x in v]
    return v


def verify_event(event: Mapping[str, Any], proof: Mapping[str, Any], root: Optional[str] = None) -> Dict[str, Any]:
    """Run all three checks for one event.

    Args:
        event: ``data`` of ``GET /v1/audit/events/{seq}``.
        proof: ``data`` of ``GET /v1/audit/proof/{seq}``.
        root: Root to verify against. Defaults to ``proof["batch"]["merkle_root"]``;
            pass the externally anchored root for an independent check.

    Returns:
        ``{"ok": bool, "checks": {...}, "reason": str | None, "root_source": "proof" | "provided",
        "independent": bool}``. ``independent`` is true only when ``root`` was passed.
    """
    checks: Dict[str, bool] = {}
    # A root read from the proof response only shows the API agrees with itself; a root the
    # caller supplies (the externally anchored one) is what makes the check independent.
    root_source = "provided" if root else "proof"
    prov = {"root_source": root_source, "independent": root_source == "provided"}
    batch = proof.get("batch") or {}
    seq: Any = event.get("seq")
    checks["event_hash"] = verify_event_hash(event)
    # The hash only proves `canonical`; the fields a caller actually reads (event_type,
    # payload, ...) must be the ones `canonical` commits to, or a server could serve an
    # honest canonical next to a different payload.
    checks["fields_match_canonical"] = _fields_match_canonical(event)
    checks["same_event"] = (
        proof.get("seq") == seq and str(proof.get("event_hash", "")).lower() == str(event.get("event_hash", "")).lower()
    )
    try:
        first, last = int(batch["first_seq"]), int(batch["last_seq"])
        leaf_count = last - first + 1
        exp_len = expected_proof_length(leaf_count)
        checks["seq_in_batch"] = first <= int(seq) <= last
    except (KeyError, TypeError, ValueError):
        return {"ok": False, "checks": checks, "reason": "proof.batch is missing first_seq/last_seq", **prov}
    server_len = proof.get("expected_proof_length")
    checks["server_length_agrees"] = server_len is None or int(server_len) == exp_len
    merkle_proof: List[str] = list(proof.get("merkle_proof") or [])
    checks["merkle"] = verify_merkle_proof(
        str(event.get("event_hash", "")), root or str(batch.get("merkle_root", "")), merkle_proof, exp_len
    )
    failed = [k for k, v in checks.items() if not v]
    if event.get("canonical_withheld"):
        # Public view of an event that names an account: identifiers are redacted and
        # canonical is withheld. Merkle inclusion still verifies; content cannot.
        return {
            "ok": False,
            "checks": checks,
            "leaf_count": leaf_count,
            "expected_proof_length": exp_len,
            "reason": "canonical withheld for this event (account identifiers redacted); "
                      "only Merkle inclusion was checked. Fetch it with the key of the account it names to verify content.",
            **prov,
        }
    return {
        "ok": not failed,
        "checks": checks,
        "leaf_count": leaf_count,
        "expected_proof_length": exp_len,
        "reason": ("failed: " + ", ".join(failed)) if failed else None,
        **prov,
    }


def verify_chain(events: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Check that a range of events forms one unbroken hash chain.

    Seqs must be contiguous, each ``prev_event_hash`` must equal the previous event's
    ``event_hash``, and every ``event_hash`` must recompute. ``verify_event`` checks one
    event against itself and its proof and cannot see a deleted or reordered
    predecessor; this can, over the range passed. Events may be in any order.

    Returns:
        ``{"ok", "count", "first_seq", "last_seq", "breaks": [{"seq", "problem"}]}`` where
        problem is ``seq_gap``, ``prev_hash_mismatch``, ``event_hash_invalid`` or ``duplicate_seq``.
    """
    try:
        ordered = sorted(events, key=lambda e: int(e.get("seq")))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return {"ok": False, "count": len(events), "first_seq": None, "last_seq": None,
                "breaks": [{"seq": None, "problem": "seq_invalid"}]}
    breaks: List[Dict[str, Any]] = []
    for k, e in enumerate(ordered):
        seq = int(e.get("seq"))  # type: ignore[arg-type]
        if not verify_event_hash(e):
            breaks.append({"seq": seq, "problem": "event_hash_invalid"})
        if k == 0:
            continue
        p = ordered[k - 1]
        pseq = int(p.get("seq"))  # type: ignore[arg-type]
        if seq == pseq:
            breaks.append({"seq": seq, "problem": "duplicate_seq"})
            continue
        if seq != pseq + 1:
            breaks.append({"seq": seq, "problem": "seq_gap"})
        elif str(e.get("prev_event_hash", "")).lower() != str(p.get("event_hash", "")).lower():
            breaks.append({"seq": seq, "problem": "prev_hash_mismatch"})
    return {
        "ok": bool(ordered) and not breaks,
        "count": len(ordered),
        "first_seq": int(ordered[0]["seq"]) if ordered else None,
        "last_seq": int(ordered[-1]["seq"]) if ordered else None,
        "breaks": breaks,
    }
