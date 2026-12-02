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
    if not isinstance(proof, (list, tuple)) or not _is_int(expected_length) or len(proof) != expected_length:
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
    checks that the canonical string commits to the same ``seq``. Never raises on
    JSON-shaped input: anything malformed is ``False``.
    """
    try:
        return _verify_event_hash(event)
    except Exception:  # noqa: BLE001 - a verifier answers False, it does not crash the caller
        return False


def _verify_event_hash(event: Mapping[str, Any]) -> bool:
    if not isinstance(event, Mapping):
        return False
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
    ``Infinity`` (not JSON) are refused too. Numbers are kept as exact ``Decimal``s. Nesting
    deeper than ``_MAX_CANONICAL_DEPTH`` is refused before parsing (the decoder is recursive and
    would otherwise raise ``RecursionError``).
    """
    if _nesting_depth(canonical) > _MAX_CANONICAL_DEPTH:
        return None
    try:
        return json.loads(
            canonical,
            object_pairs_hook=_reject_duplicates,
            parse_float=Decimal,
            parse_int=Decimal,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return None


# Real events nest a few levels; this bound keeps the parser and the field comparison far from
# the interpreter's recursion limit.
_MAX_CANONICAL_DEPTH = 64


def _nesting_depth(text: str) -> int:
    """Deepest ``[``/``{`` nesting in ``text``, ignoring brackets inside JSON strings."""
    depth = deepest = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
        elif ch in "]}":
            depth -= 1
    return deepest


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

# The same for the proof: anchor bookkeeping and descriptive text that neither the Merkle root
# nor the batch bounds commit to. ``batch_num`` joins them unless an anchored batch that names
# one was passed (then it is checked). ``verify_event`` reports the served ones as
# ``unauthenticated_proof_fields``.
_UNAUTHENTICATED_PROOF_FIELDS = ("verify_algo", "verify_snippet")
_UNAUTHENTICATED_BATCH_FIELDS = ("anchored_at_ms", "anchor_target", "anchor_ref", "anchor_public_url")


_ISO_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:?[0-9]{2})$"
)


def _iso_to_ms(text: str) -> Optional[int]:
    """Milliseconds since the epoch for an ISO-8601 timestamp, sub-millisecond digits truncated.

    Every component must be in range (year 0001-9999, a real calendar day, hour 0-23, minute and
    second 0-59, offset hours 0-23 and minutes 0-59); anything else is ``None``. Same rules as the
    TypeScript SDK's ``isoToMs``.
    """
    import datetime as _dt

    if not isinstance(text, str):
        return None
    m = _ISO_RE.fullmatch(text)  # "$" alone would accept a trailing newline
    if not m:
        return None
    y, mo, d, h, mi, se, frac, zone = m.groups()
    try:
        moment = _dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(se))
    except (ValueError, OverflowError):
        return None
    off_min = 0
    if zone != "Z":
        z = zone.replace(":", "")
        zh, zm = int(z[1:3]), int(z[3:5])
        if zh > 23 or zm > 59:
            return None
        off_min = (zh * 60 + zm) if z[0] == "+" else -(zh * 60 + zm)
    days = (moment.date() - _dt.date(1970, 1, 1)).days
    secs = ((days * 24 + moment.hour) * 60 + moment.minute - off_min) * 60 + moment.second
    return secs * 1000 + int(((frac or "") + "000")[:3])


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _fields_match_canonical(event: Mapping[str, Any], require_all: bool = False) -> bool:
    """True when every bound top-level field equals its value inside ``canonical``.

    ``canonical`` must parse to exactly one reading (no repeated keys). Top-level fields
    must match in type and value; inside ``payload`` a canonical number may be served as its
    plain decimal string (see ``_value_equal``). ``created_at_ms`` must be ``canonical``'s
    ``created_at`` in milliseconds (sub-millisecond digits truncated). With ``require_all``
    (used by ``verify_event`` and ``verify_chain``) a bound field ``canonical`` carries must
    also be served. Never raises on JSON-shaped input: anything malformed is ``False``.
    """
    try:
        return _fields_match_canonical_impl(event, require_all)
    except Exception:  # noqa: BLE001 - a verifier answers False, it does not crash the caller
        return False


def _fields_match_canonical_impl(event: Mapping[str, Any], require_all: bool) -> bool:
    if not isinstance(event, Mapping):
        return False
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
            pass the externally anchored root (64 hex chars) for an independent check, or the
            anchored batch ``{"merkle_root", "first_seq", "last_seq"}`` (optionally
            ``"batch_num"``) so its bounds (not the API's) set the seq range and the proof
            length. A ``root`` that is passed must hold a valid 64-hex root: anything else
            (missing or empty ``merkle_root``, a number, ...) fails; it never falls back to the
            root inside ``proof``.

    Returns:
        ``{"ok": bool, "checks": {...}, "reason": str | None, "root_source": "proof" | "provided",
        "independent": bool, "unauthenticated_fields": [str], "unauthenticated_proof_fields": [str]}``.
        ``independent`` is true only when a passed root was valid and the Merkle check used it.
        ``unauthenticated_fields`` lists served event fields nothing verifiable commits to
        (``batch_id``, ``hash_recipe``); ``unauthenticated_proof_fields`` does the same for the
        proof (anchor metadata such as ``batch.anchored_at_ms``, ``verify_algo``, and
        ``batch.batch_num`` unless an anchored batch with ``batch_num`` was passed). ``ok`` says
        nothing about either list. Never raises on JSON-shaped input.
    """
    try:
        return _verify_event(event, proof, root)
    except Exception as exc:  # noqa: BLE001 - a verifier answers ok=False, it does not crash the caller
        return {
            "ok": False,
            "checks": {},
            "reason": "malformed input (" + type(exc).__name__ + ")",
            "root_source": "proof" if root is None else "provided",
            "independent": False,
            "unauthenticated_fields": [],
            "unauthenticated_proof_fields": [],
        }


def _verify_event(
    event: Mapping[str, Any], proof: Mapping[str, Any], root: Union[str, Mapping[str, Any], None]
) -> Dict[str, Any]:
    checks: Dict[str, bool] = {}
    # A root read from the proof response only shows the API agrees with itself; a root the
    # caller supplies (the externally anchored one) is what makes the check independent. A
    # passed root must be usable: never fall back to the proof's own root behind a caller who
    # meant to check against something else.
    root_source = "proof" if root is None else "provided"
    anchored: Optional[Mapping[str, Any]] = root if isinstance(root, Mapping) else None
    root_hex: Optional[str] = None
    if root is not None:
        candidate: Any = anchored.get("merkle_root") if anchored is not None else root
        if _is_hex32(candidate):
            root_hex = candidate
    prov: Dict[str, Any] = {
        "root_source": root_source,
        # set when the Merkle check actually runs against the passed root
        "independent": False,
        "unauthenticated_fields": [],
        "unauthenticated_proof_fields": [],
    }
    if not isinstance(event, Mapping) or not isinstance(proof, Mapping):
        return {"ok": False, "checks": checks, "reason": "event and proof must be objects", **prov}
    prov["unauthenticated_fields"] = [f for f in _UNAUTHENTICATED_FIELDS if event.get(f) is not None]
    if root is not None and root_hex is None:
        what = "anchored batch merkle_root" if anchored is not None else "root"
        return {"ok": False, "checks": checks, "reason": what + " must be a 64-hex Merkle root", **prov}
    batch_raw: Any = proof.get("batch")
    if batch_raw is not None and not isinstance(batch_raw, Mapping):
        return {"ok": False, "checks": checks, "reason": "proof.batch must be an object", **prov}
    batch: Mapping[str, Any] = batch_raw or {}
    bounds: Mapping[str, Any] = anchored if anchored is not None else batch
    seq: Any = event.get("seq")
    checks["event_hash"] = verify_event_hash(event)
    # The hash only proves `canonical`; the fields a caller actually reads (event_type,
    # payload, ...) must be the ones `canonical` commits to, or a server could serve an
    # honest canonical next to a different payload.
    checks["fields_match_canonical"] = _fields_match_canonical(event, require_all=True)
    checks["same_event"] = (
        _is_int(seq)
        and proof.get("seq") == seq
        and _is_hex32(proof.get("event_hash"))
        and str(proof.get("event_hash")).lower() == str(event.get("event_hash", "")).lower()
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
    batch_num_checked = False
    if anchored is not None:
        same_bounds = batch.get("first_seq") == first and batch.get("last_seq") == last
        # The anchored batch_num (when the caller has one) must be the batch the proof names.
        a_num: Any = anchored.get("batch_num")
        p_num: Any = batch.get("batch_num")
        same_num = True
        if a_num is not None:
            batch_num_checked = True
            same_num = _is_int(a_num) and (p_num is None or (_is_int(p_num) and p_num == a_num))
        checks["batch_matches_anchor"] = same_bounds and same_num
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
    # leaf_count is the batch size the bounds fix; a served one that disagrees describes another batch.
    served_count = proof.get("leaf_count")
    checks["leaf_count_agrees"] = served_count is None or (_is_int(served_count) and served_count == leaf_count)
    mp: Any = proof.get("merkle_proof")
    prov["independent"] = root_hex is not None
    checks["merkle"] = isinstance(mp, (list, tuple)) and verify_merkle_proof(
        str(event.get("event_hash", "")), root_hex or str(batch.get("merkle_root", "")), list(mp), exp_len
    )
    prov["unauthenticated_proof_fields"] = (
        [f for f in _UNAUTHENTICATED_PROOF_FIELDS if proof.get(f) is not None]
        + ["batch." + f for f in _UNAUTHENTICATED_BATCH_FIELDS if batch.get(f) is not None]
        + (["batch.batch_num"] if batch.get("batch_num") is not None and not batch_num_checked else [])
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
                      "only Merkle inclusion was checked. Fetch it with the key of the account it names "
                      "to verify content.",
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
    ``event_hash``, every ``event_hash`` must recompute, and every bound field ``canonical``
    carries must be served with the value it commits to (as in ``verify_event``, so an event
    with its ``payload`` removed is a break). ``verify_event`` checks one event against itself
    and its proof and cannot see a deleted or reordered predecessor; this can, over the range
    passed. Pass ``data`` objects of ``GET /v1/audit/events/{seq}``, in any order. Never raises
    on JSON-shaped input.

    Returns:
        ``{"ok", "count", "first_seq", "last_seq", "breaks": [{"seq", "problem"}]}`` where
        problem is ``seq_gap``, ``prev_hash_mismatch``, ``event_hash_invalid``, ``fields_mismatch``
        (a bound field is missing or differs from its ``canonical``), ``duplicate_seq`` or
        ``seq_invalid``.
    """
    try:
        return _verify_chain(events)
    except Exception:  # noqa: BLE001 - a verifier answers ok=False, it does not crash the caller
        return {"ok": False, "count": 0, "first_seq": None, "last_seq": None,
                "breaks": [{"seq": None, "problem": "seq_invalid"}]}


def _verify_chain(events: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    if isinstance(events, (str, bytes, Mapping)):
        events = []
    items = list(events)
    if not items or not all(isinstance(e, Mapping) and _is_int(e.get("seq")) for e in items):
        return {"ok": False, "count": len(items), "first_seq": None, "last_seq": None,
                "breaks": [{"seq": None, "problem": "seq_invalid"}] if items else []}
    ordered = sorted(items, key=lambda e: e["seq"])
    breaks: List[Dict[str, Any]] = []
    for k, e in enumerate(ordered):
        seq: int = e["seq"]
        if not verify_event_hash(e):
            breaks.append({"seq": seq, "problem": "event_hash_invalid"})
        elif not _fields_match_canonical(e, require_all=True):
            breaks.append({"seq": seq, "problem": "fields_mismatch"})
        if k == 0:
            continue
        pseq: int = ordered[k - 1]["seq"]
        if seq == pseq:
            breaks.append({"seq": seq, "problem": "duplicate_seq"})
            continue
        if seq != pseq + 1:
            breaks.append({"seq": seq, "problem": "seq_gap"})
        elif str(e.get("prev_event_hash", "")).lower() != str(ordered[k - 1].get("event_hash", "")).lower():
            breaks.append({"seq": seq, "problem": "prev_hash_mismatch"})
    return {
        "ok": bool(ordered) and not breaks,
        "count": len(ordered),
        "first_seq": ordered[0]["seq"] if ordered else None,
        "last_seq": ordered[-1]["seq"] if ordered else None,
        "breaks": breaks,
    }
