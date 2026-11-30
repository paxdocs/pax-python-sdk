"""3.2.0: root provenance, verify_chain, response gate, WS sign-in errors."""
import hashlib
import json

import pytest
import responses

import pax_api.ws_client as wsmod
from pax_api import PaxClient, PaxError, PaxWSClient, verify_chain, verify_event
from pax_api.audit import _fields_match_canonical
import pathlib

BASE = "https://api.predictasiax.com"
_FX = json.loads((pathlib.Path(__file__).parent / "fixtures" / "audit_seq_1866215.json").read_text())


def _load():
    return json.loads(json.dumps(_FX))


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _mk(seq, prev, payload):
    canonical = json.dumps({"seq": seq, "event_type": "t", "payload": payload}, separators=(",", ":"))
    # served the way GET /v1/audit/events/{seq} serves it: the bound fields next to canonical
    return {"seq": seq, "event_type": "t", "payload": payload, "prev_event_hash": prev,
            "canonical": canonical, "event_hash": _sha(prev + canonical)}


def _chain(n):
    out, prev = [], "0" * 64
    for i in range(1, n + 1):
        e = _mk(i, prev, {"i": i})
        out.append(e)
        prev = e["event_hash"]
    return out


# ── root provenance ─────────────────────────────────────────────────────────
def test_proof_root_is_not_independent():
    fx = _load()
    r = verify_event(fx["event"], fx["proof"])
    assert r["ok"] is True
    assert r["root_source"] == "proof" and r["independent"] is False


def test_supplied_root_is_independent():
    fx = _load()
    r = verify_event(fx["event"], fx["proof"], fx["proof"]["batch"]["merkle_root"])
    assert r["ok"] is True and r["root_source"] == "provided" and r["independent"] is True
    r2 = verify_event(fx["event"], fx["proof"], "ab" * 32)
    assert r2["ok"] is False and r2["checks"]["merkle"] is False


# ── lossless numbers (already exact in Python; guard it) ─────────────────────
def test_large_numbers_compare_exactly():
    c = '{"seq":1,"event_type":"t","payload":{"amt":9007199254740993,"px":1716.73388210524519}}'
    ok = {"seq": 1, "event_type": "t",
          "payload": {"amt": 9007199254740993, "px": "1716.73388210524519"}, "canonical": c}
    assert _fields_match_canonical(ok)
    bad = dict(ok, payload={"amt": 9007199254740992, "px": "1716.73388210524519"})
    assert not _fields_match_canonical(bad)
    bad2 = dict(ok, payload={"amt": 9007199254740993, "px": "1716.7338821052451"})
    assert not _fields_match_canonical(bad2)


# ── verify_chain ────────────────────────────────────────────────────────────
def test_chain_ok_any_order():
    c = _chain(5)
    r = verify_chain([c[3], c[0], c[4], c[2], c[1]])
    assert r == {"ok": True, "count": 5, "first_seq": 1, "last_seq": 5, "breaks": []}


def test_chain_gap():
    c = _chain(4)
    assert verify_chain([c[0], c[1], c[3]])["breaks"] == [{"seq": 4, "problem": "seq_gap"}]


def test_chain_substitute():
    c = _chain(3)
    forged = _mk(2, "f" * 64, {"i": 99})
    b = verify_chain([c[0], forged, c[2]])["breaks"]
    assert {"seq": 2, "problem": "prev_hash_mismatch"} in b
    assert {"seq": 3, "problem": "prev_hash_mismatch"} in b


def test_chain_edit_and_duplicate():
    c = _chain(2)
    edited = dict(c[1], canonical=c[1]["canonical"].replace('"i":2', '"i":3'))
    b = verify_chain([c[0], edited, c[1]])["breaks"]
    assert {"seq": 2, "problem": "event_hash_invalid"} in b
    assert {"seq": 2, "problem": "duplicate_seq"} in b


def test_chain_empty_not_ok():
    assert verify_chain([])["ok"] is False


# ── response gate ───────────────────────────────────────────────────────────
@responses.activate
def test_redirect_refused():
    responses.add(responses.GET, f"{BASE}/v1/health", status=302, headers={"Location": "https://evil.example/"})
    with pytest.raises(PaxError) as ei:
        PaxClient(base_url=BASE).get_health()
    assert ei.value.code == "UNEXPECTED_REDIRECT"
    assert len(responses.calls) == 1


@responses.activate
def test_error_only_2xx_is_error():
    responses.add(responses.GET, f"{BASE}/v1/health", status=200,
                  json={"error": {"code": "UPSTREAM_ERROR", "message": "x"}})
    with pytest.raises(PaxError):
        PaxClient(base_url=BASE, max_retries=1).get_health()


@responses.activate
def test_data_with_error_null_still_ok():
    responses.add(responses.GET, f"{BASE}/v1/health", status=200,
                  json={"ok": True, "data": {"status": "ok"}, "error": None})
    assert PaxClient(base_url=BASE).get_health()["data"]["status"] == "ok"


def test_base_url_with_credentials_refused():
    with pytest.raises(ValueError):
        PaxClient(base_url="https://u:p@api.predictasiax.com")


# ── WebSocket ───────────────────────────────────────────────────────────────
class _App:
    last = None

    def __init__(self, url, on_open=None, on_message=None, on_error=None, on_close=None):
        self.on_open, self.on_message, self.on_error, self.sent, self.sock = on_open, on_message, on_error, [], object()
        _App.last = self

    def send(self, d):
        self.sent.append(json.loads(d))

    def run_forever(self, **_kw):
        self.on_open(self)

    def close(self):
        pass


def test_auth_denied_reaches_on_error(monkeypatch):
    monkeypatch.setattr(wsmod.websocket, "WebSocketApp", _App)
    c = PaxWSClient(token_provider=lambda: "wst_1")
    errs = []
    c.on_error(errs.append)
    c._connect_and_run(ping_interval=25, ping_timeout=10)
    _App.last.on_message(_App.last, json.dumps({"type": "auth_denied", "code": "TOKEN_EXPIRED"}))
    _App.last.on_message(_App.last, json.dumps({"type": "force_logout"}))
    assert [e.code for e in errs] == ["WS_AUTH_DENIED", "WS_FORCE_LOGOUT"]


def test_ws_api_base_url_must_be_secure():
    with pytest.raises(ValueError):
        PaxWSClient(api_key="sk_live_x", api_base_url="http://api.example.com")
    with pytest.raises(ValueError):
        PaxWSClient(api_key="sk_live_x", api_base_url="https://u:p@api.example.com")
    PaxWSClient(api_key="sk_live_x", api_base_url="http://127.0.0.1:8787")
