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
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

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
    c = _parse_canonical(canonical)
    if not isinstance(c, dict) or not _exact_equal(c.get("seq"), event.get("seq")):
        return False
    digest = hashlib.sha256((str(prev).lower() + canonical).encode("utf-8")).hexdigest()
    return digest == str(expected).lower()




class _CanonicalError(ValueError):
    pass


def _reject_duplicates(pairs: List[Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _CanonicalError("duplicate key in canonical: %r" % (k,))
        out[k] = v
    return out


def _reject_constant(name: str) -> Any:
    raise _CanonicalError("non-JSON number in canonical: " + name)


def _parse_canonical(canonical: str) -> Any:
    """Parse ``canonical`` strictly; ``None`` when it does not have exactly one reading.

    A repeated key in any object is refused: JSON parsers disagree on which copy wins, so
    two auditors could read different content out of the same hashed bytes. ``NaN`` and
    ``Infinity`` (not JSON) are refused too. Numbers are kept as exact ``Decimal``s.
    """
    try:
        return json.loads(
            canonical,
            object_pairs_hook=_reject_duplicates,
            parse_float=Decimal,
            parse_int=Decimal,
            parse_constant=_reject_constant,
        )
    except ValueError:
        return None


# A served decimal string that may stand for a JSON number in ``canonical``: plain decimal
# notation only (no exponent, no leading "+" or ".", no surrounding space).
_PLAIN_DECIMAL = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float, Decimal)) and not isinstance(v, bool)


def _num_equal(a: Any, b: Any) -> bool:
    try:
        da = a if isinstance(a, Decimal) else Decimal(repr(a) if isinstance(a, float) else a)
        db = b if isinstance(b, Decimal) else Decimal(repr(b) if isinstance(b, float) else b)
        return da.is_finite() and db.is_finite() and da == db
    except (InvalidOperation, ValueError, TypeError):
        return False


def _value_equal(c: Any, v: Any, lossless_numbers: bool) -> bool:
    """``c`` (from canonical) and ``v`` (as served) are the same JSON value.

    Types must match: a string equals only the identical string, a number only a number of
    the same exact value, ``true``/``false``/``null`` only themselves, and objects and arrays
    member by member. With ``lossless_numbers`` (inside ``payload`` only) a canonical number
    may also be served as its plain decimal string, because the API returns numbers a double
    cannot hold exactly that way. The reverse (a canonical string served as a number) never
    matches.
    """
    if c is None or isinstance(c, bool):
        return v is c
    if _is_number(c):
        if _is_number(v):
            return _num_equal(c, v)
        if lossless_numbers and isinstance(v, str) and _PLAIN_DECIMAL.match(v):
            return _num_equal(c, Decimal(v))
        return False
    if isinstance(c, str):
        return isinstance(v, str) and v == c
    if isinstance(c, dict):
        return (
            isinstance(v, Mapping)
            and set(c.keys()) == set(str(k) for k in v.keys())
            and all(_value_equal(c[k], v[k], lossless_numbers) for k in c)
        )
    if isinstance(c, list):
        return (
            isinstance(v, (list, tuple))
            and len(v) == len(c)
            and all(_value_equal(x, y, lossless_numbers) for x, y in zip(c, v))
        )
    return False


def _exact_equal(c: Any, v: Any) -> bool:
    return _value_equal(c, v, lossless_numbers=False)


_BOUND_FIELDS = ("seq", "event_type", "payload", "event_id", "emitter", "schema_version", "idempotency_key")

# Served fields nothing verifiable commits to: not ``canonical``, not the Merkle root, not the
# anchored batch. ``batch_id`` is the server's internal label for the batch (the anchor names it
# by ``batch_num`` and ``first_seq``/``last_seq``); ``hash_recipe`` is descriptive text.
# ``verify_event`` reports which of them were served as ``unauthenticated_fields``.
_UNAUTHENTICATED_FIELDS = ("batch_id", "hash_recipe")


_ISO_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:?[0-9]{2})$"
)


def _iso_to_ms(text: str) -> Optional[int]:
    """Milliseconds since the epoch for an ISO-8601 timestamp, sub-millisecond digits truncated."""
    import calendar

    m = _ISO_RE.match(text)
    if not m:
        return None
    y, mo, d, h, mi, se, frac, zone = m.groups()
    try:
        secs = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(se), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    ms = secs * 1000 + int(((frac or "") + "000")[:3])
    if zone != "Z":
        z = zone.replace(":", "")
        off = (int(z[1:3]) * 60 + int(z[3:5])) * 60000
        ms -= off if z[0] == "+" else -off
    return ms


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _fields_match_canonical(event: Mapping[str, Any], require_all: bool = False) -> bool:
    """True when every bound top-level field equals its value inside ``canonical``.

    ``canonical`` must parse to exactly one reading (no repeated keys). Top-level fields
    must match in type and value; inside ``payload`` a canonical number may be served as its
    plain decimal string (see ``_value_equal``). ``created_at_ms`` must be ``canonical``'s
    ``created_at`` in milliseconds (sub-millisecond digits truncated). With ``require_all``
    (used by ``verify_event``) a bound field ``canonical`` carries must also be served.
    """
    canonical = event.get("canonical")
    if not isinstance(canonical, str):
        return False
    c = _parse_canonical(canonical)
    if not isinstance(c, dict):
        return False
    for f in _BOUND_FIELDS:
        if f not in event:
            if require_all and f in c:
                return False
            continue
        if f not in c or not _value_equal(c[f], event[f], lossless_numbers=(f == "payload")):
            return False
    if "created_at_ms" in event:
        created = c.get("created_at")
        ms = _iso_to_ms(created) if isinstance(created, str) else None
        served = event["created_at_ms"]
        if ms is None or not _is_int(served) or served != ms:
            return False
    elif require_all and "created_at" in c:
        return False
    return True


fields_match_canonical = _fields_match_canonical


def verify_event(
    event: Mapping[str, Any], proof: Mapping[str, Any], root: Union[str, Mapping[str, Any], None] = None
) -> Dict[str, Any]:
    """Run all three checks for one event.

    Args:
        event: ``data`` of ``GET /v1/audit/events/{seq}``.
        proof: ``data`` of ``GET /v1/audit/proof/{seq}``.
        root: Root to verify against. Defaults to ``proof["batch"]["merkle_root"]``;
            pass the externally anchored root for an independent check, or the anchored batch
            ``{"merkle_root", "first_seq", "last_seq"}`` so its bounds (not the API's) set the
            seq range and the proof length.

    Returns:
        ``{"ok": bool, "checks": {...}, "reason": str | None, "root_source": "proof" | "provided",
        "independent": bool, "unauthenticated_fields": [str]}``. ``independent`` is true only
        when ``root`` was passed. ``unauthenticated_fields`` lists served fields nothing
        verifiable commits to (``batch_id``, ``hash_recipe``): ``ok`` says nothing about them, so
        identify the batch by ``batch_num`` / ``first_seq`` / ``last_seq`` instead of ``batch_id``.
    """
    checks: Dict[str, bool] = {}
    # A root read from the proof response only shows the API agrees with itself; a root the
    # caller supplies (the externally anchored one) is what makes the check independent.
    root_source = "provided" if root else "proof"
    prov: Dict[str, Any] = {
        "root_source": root_source,
        "independent": root_source == "provided",
        "unauthenticated_fields": [f for f in _UNAUTHENTICATED_FIELDS if event.get(f) is not None],
    }
    batch: Mapping[str, Any] = proof.get("batch") or {}
    anchored = root if isinstance(root, Mapping) else None
    root_hex: Optional[str] = str(anchored.get("merkle_root", "")) if anchored is not None else (
        root if isinstance(root, str) else None
    )
    bounds: Mapping[str, Any] = anchored if anchored is not None else batch
    seq: Any = event.get("seq")
    checks["event_hash"] = verify_event_hash(event)
    # The hash only proves `canonical`; the fields a caller actually reads (event_type,
    # payload, ...) must be the ones `canonical` commits to, or a server could serve an
    # honest canonical next to a different payload.
    checks["fields_match_canonical"] = _fields_match_canonical(event, require_all=True)
    checks["same_event"] = (
        proof.get("seq") == seq and str(proof.get("event_hash", "")).lower() == str(event.get("event_hash", "")).lower()
    )
    first_raw: Any = bounds.get("first_seq")
    last_raw: Any = bounds.get("last_seq")
    # Integers only (no "5", 5.0 or True), first >= 1 and last >= first: an empty or inverted
    # batch gives a proof length of 0, and an empty proof "proves" a leaf equal to the root.
    if not (_is_int(first_raw) and _is_int(last_raw) and 1 <= first_raw <= last_raw):
        where = "anchored batch" if anchored is not None else "proof.batch"
        return {"ok": False, "checks": checks, "reason": where + " has no valid first_seq/last_seq", **prov}
    first: int = first_raw
    last: int = last_raw
    if anchored is not None:
        checks["batch_matches_anchor"] = batch.get("first_seq") == first and batch.get("last_seq") == last
    leaf_count = last - first + 1
    exp_len = expected_proof_length(leaf_count)
    checks["seq_in_batch"] = _is_int(seq) and first <= seq <= last
    # batch_seq is the event's 0-based position in its batch (the sealer stores the ordinal of
    # seq in the sealed range), so seq and the batch bounds fix it; a served batch_seq or proof
    # leaf_index that disagrees places the event somewhere else in the batch.
    pos: Optional[int] = seq - first if _is_int(seq) else None
    batch_seq: Any = event.get("batch_seq")
    leaf_index: Any = proof.get("leaf_index")
    checks["position_in_batch"] = (
        pos is not None
        and (batch_seq is None or (_is_int(batch_seq) and batch_seq == pos))
        and (leaf_index is None or (_is_int(leaf_index) and leaf_index == pos))
    )
    server_len = proof.get("expected_proof_length")
    checks["server_length_agrees"] = server_len is None or (_is_int(server_len) and server_len == exp_len)
    merkle_proof: List[str] = list(proof.get("merkle_proof") or [])
    checks["merkle"] = verify_merkle_proof(
        str(event.get("event_hash", "")), root_hex or str(batch.get("merkle_root", "")), merkle_proof, exp_len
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
        problem is ``seq_gap``, ``prev_hash_mismatch``, ``event_hash_invalid``, ``fields_mismatch``
        (a field passed with an event differs from its ``canonical``) or ``duplicate_seq``.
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
        elif not _fields_match_canonical(e):
            breaks.append({"seq": seq, "problem": "fields_mismatch"})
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
