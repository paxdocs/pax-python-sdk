"""3.3.2: created_at -> created_at_ms conversion rejects out-of-range components, matching the
TypeScript SDK on the shared vectors in fixtures/iso_to_ms_vectors.json."""
import hashlib
import json
import pathlib

import pytest

from pax_api import fields_match_canonical
from pax_api.audit import _iso_to_ms, verify_event_hash

_VECTORS = json.loads((pathlib.Path(__file__).parent / "fixtures" / "iso_to_ms_vectors.json").read_text())["vectors"]


@pytest.mark.parametrize("vec", _VECTORS, ids=[repr(v["input"]) for v in _VECTORS])
def test_shared_vectors(vec):
    assert _iso_to_ms(vec["input"]) == vec["expected_ms"]


def test_non_string_is_none():
    for v in (None, 1796000000000, b"2026-01-01T00:00:00Z", ["2026-01-01T00:00:00Z"]):
        assert _iso_to_ms(v) is None


def _event(created_at, created_at_ms):
    canonical = json.dumps(
        {
            "created_at": created_at,
            "emitter": "poc",
            "event_id": "evt_1",
            "event_type": "test.event",
            "idempotency_key": "k1",
            "payload": {"x": 1},
            "schema_version": 1,
            "seq": 5,
        },
        separators=(", ", ": "),
    )
    prev = "0" * 64
    return {
        "seq": 5,
        "event_type": "test.event",
        "payload": {"x": 1},
        "event_id": "evt_1",
        "emitter": "poc",
        "schema_version": 1,
        "idempotency_key": "k1",
        "created_at_ms": created_at_ms,
        "prev_event_hash": prev,
        "canonical": canonical,
        "event_hash": hashlib.sha256((prev + canonical).encode()).hexdigest(),
    }


# The researcher's cases: event_hash verifies, so only the created_at_ms binding decides.
@pytest.mark.parametrize(
    "created_at,ms,want",
    [
        ("2026-13-15T00:00:00Z", 1799971200000, False),
        ("2026-00-15T00:00:00Z", 1765756800000, False),
        ("0099-06-15T12:00:00Z", -59028696000000, True),
        ("0099-06-15T12:00:00Z", 929448000000, False),
        ("2026-11-30T00:00:00Z", 1795996800000, True),
    ],
)
def test_created_at_ms_binding(created_at, ms, want):
    ev = _event(created_at, ms)
    assert verify_event_hash(ev)
    assert fields_match_canonical(ev, require_all=True) is want
