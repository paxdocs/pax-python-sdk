import json

import pax_api.ws_client as wsmod
from pax_api.ws_client import PaxWSClient


class _FakeApp:
    instances = []

    def __init__(self, url, on_open=None, on_message=None, on_error=None, on_close=None):
        self.url, self.on_open, self.sent, self.sock = url, on_open, [], object()
        _FakeApp.instances.append(self)

    def send(self, data):
        self.sent.append(json.loads(data))

    def run_forever(self, **_kw):
        self.on_open(self)

    def close(self):
        pass


def _run_once(client):
    client._connect_and_run(ping_interval=25, ping_timeout=10)
    return _FakeApp.instances[-1].sent


def test_fresh_token_per_connect_and_auth_before_subscribe(monkeypatch):
    monkeypatch.setattr(wsmod.websocket, "WebSocketApp", _FakeApp)
    n = {"i": 0}

    def provider():
        n["i"] += 1
        return "wst_%d" % n["i"]

    c = PaxWSClient(token_provider=provider, subscribe_on_connect=["account"])
    first = _run_once(c)
    assert first[0] == {"method": "AUTH", "token": "wst_1"}
    assert first[1] == {"method": "SUBSCRIBE", "params": ["account"]}
    assert _run_once(c)[0] == {"method": "AUTH", "token": "wst_2"}


def test_api_key_never_sent_on_socket(monkeypatch):
    monkeypatch.setattr(wsmod.websocket, "WebSocketApp", _FakeApp)
    calls = []

    def fake_create(self):
        calls.append(self.api_key if hasattr(self, "api_key") else True)
        return {"ok": True, "data": {"token": "wst_abc"}}

    monkeypatch.setattr("pax_api.client.PaxClient.create_ws_token", fake_create)
    c = PaxWSClient(api_key="sk_live_secret")
    sent = _run_once(c)
    assert sent[0] == {"method": "AUTH", "token": "wst_abc"}
    assert "sk_live_secret" not in json.dumps(sent)
    assert calls
