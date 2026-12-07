"""Webhook signature verification (3.4.0).

Every delivery carries ``X-PAX-Signature: t=<unix_ms>,v1=<hex>[,v1=<hex>]``. Each ``v1`` is
HMAC-SHA256(secret, ``"<t>.<raw_body>"``) in lowercase hex. For 24h after a secret rotation the
header carries two ``v1`` values (new and previous secret); one match is enough.
See https://docs.predictasiax.com/webhook-signing.

Pass the raw request body exactly as received (bytes or str), never re-serialized JSON::

    from pax_api import construct_webhook_event

    @app.post("/pax")
    def pax_webhook():
        event = construct_webhook_event(request.get_data(), request.headers.get("X-PAX-Signature"),
                                        [os.environ["PAX_WHSEC_CURRENT"], os.environ.get("PAX_WHSEC_PREVIOUS", "")])
        ...
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from pax_api.errors import PaxError

DEFAULT_TOLERANCE_MS = 5 * 60 * 1000
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TS = re.compile(r"^[0-9]{1,16}$")

Body = Union[bytes, bytearray, memoryview, str]


class PaxWebhookSignatureError(PaxError):
    """The X-PAX-Signature header did not verify."""

    def __init__(self, message: str = "X-PAX-Signature did not verify") -> None:
        super().__init__("WEBHOOK_SIGNATURE_INVALID", message, 0)


def parse_webhook_signature_header(header: Optional[str]) -> Optional[Tuple[int, List[str]]]:
    """``(t, [v1, ...])`` or ``None`` when the header is malformed."""
    if not header or not isinstance(header, str):
        return None
    t: Optional[str] = None
    v1: List[str] = []
    for part in header.split(","):
        k, sep, v = part.partition("=")
        if not sep:
            continue
        k, v = k.strip(), v.strip()
        if k == "t":
            t = v
        elif k == "v1" and _HEX64.match(v):
            v1.append(v)
    if not t or not _TS.match(t) or not v1:
        return None
    return int(t), v1


def _raw(body: Body) -> bytes:
    if isinstance(body, str):
        return body.encode("utf-8")
    return bytes(body)


def verify_webhook_signature(raw_body: Body, header: Optional[str], secrets: Union[str, Sequence[str]],
                             tolerance_ms: int = DEFAULT_TOLERANCE_MS, now_ms: Optional[int] = None) -> bool:
    """True when one ``v1`` matches one of ``secrets`` over the raw body and ``t`` is within
    ``tolerance_ms`` of now. Never raises on malformed input."""
    parsed = parse_webhook_signature_header(header)
    if not parsed:
        return False
    t, presented = parsed
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if abs(now - t) > tolerance_ms:
        return False
    keys = [secrets] if isinstance(secrets, str) else list(secrets or [])
    keys = [k for k in keys if isinstance(k, str) and k]
    if not keys:
        return False
    message = str(t).encode() + b"." + _raw(raw_body)
    for k in keys:
        want = hmac.new(k.encode(), message, hashlib.sha256).hexdigest()
        for got in presented:
            if hmac.compare_digest(want, got):
                return True
    return False


def construct_webhook_event(raw_body: Body, header: Optional[str], secrets: Union[str, Sequence[str]],
                            tolerance_ms: int = DEFAULT_TOLERANCE_MS, now_ms: Optional[int] = None) -> Dict[str, Any]:
    """Verify, then parse the event (``event_id``, ``event_type``, ``is_test_event``,
    ``created_at_ms``, ``data``). Raises :class:`PaxWebhookSignatureError` when it does not verify."""
    if not verify_webhook_signature(raw_body, header, secrets, tolerance_ms=tolerance_ms, now_ms=now_ms):
        raise PaxWebhookSignatureError("X-PAX-Signature did not verify (wrong secret, altered body or stale timestamp)")
    return json.loads(_raw(raw_body).decode("utf-8"))


WEBHOOK_EVENT_TYPES = (
    "trade.filled", "market.resolved", "market.created", "payout.available", "payout.paid",
    "auth.token.revoked", "price.alert.triggered", "fast_round.resolved",
    "app.connection.created", "app.connection.revoked", "settlement.credited",
    "deposit.credited", "deposit.reversed",
)
