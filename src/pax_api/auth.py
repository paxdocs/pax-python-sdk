"""HMAC request signing for the PAX API gateway.

The gateway (``https://api.predictasiax.com``) accepts three credentials:

1. ``Authorization: Bearer sk_live_...`` — the API key itself (default).
2. HMAC request signing — four ``PAX-*`` headers, no Authorization header.
3. ``Authorization: Bearer <session/OAuth token>``.

HMAC scheme (what the gateway verifies):

    canonical = timestamp + "\\n" + nonce + "\\n" + METHOD + "\\n" + path_with_query + "\\n" + body
    signature = base64(HMAC-SHA256(key=api_key, msg=canonical))

    PAX-ADDRESS:   <key id, e.g. api_0123456789ab>
    PAX-TIMESTAMP: <unix seconds>            accepted window: +/-300 s
    PAX-NONCE:     <random, single use>      remembered for 600 s per key
    PAX-SIGNATURE: <base64 signature>

``api_key`` is the full ``sk_live_...`` string shown once at mint time;
``path_with_query`` is the request path as sent on the wire, including the
``/v1`` prefix and the query string (e.g. ``/v1/orders?status=open``);
``body`` is the exact request body bytes (empty string when there is none).
A fresh timestamp and nonce are required for every attempt, including retries.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from typing import Dict, Optional


def build_canonical(timestamp: str, nonce: str, method: str, path_with_query: str, body: str) -> str:
    """Return the exact string the gateway signs (exposed for debugging)."""
    return "\n".join([str(timestamp), nonce, method.upper(), path_with_query, body or ""])


def sign_request(
    method: str,
    path_with_query: str,
    body: str,
    key_id: str,
    api_key: str,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Build the four ``PAX-*`` HMAC headers for one request attempt.

    Args:
        method: HTTP method; upper-cased before signing.
        path_with_query: Path including ``/v1`` and the query string.
        body: Raw body exactly as sent (``""`` when there is none).
        key_id: The key's id (``api_...``), sent as ``PAX-ADDRESS``.
        api_key: The full ``sk_live_...`` key, used as the HMAC key.
        timestamp: Unix seconds override (tests only).
        nonce: Nonce override (tests only). Never reuse a nonce.
    """
    if not key_id or not api_key:
        raise ValueError("HMAC signing needs both key_id (api_...) and api_key (sk_live_...)")
    ts = str(int(timestamp if timestamp is not None else time.time()))
    n = nonce or secrets.token_hex(16)
    msg = build_canonical(ts, n, method, path_with_query, body)
    digest = hmac.new(api_key.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).digest()
    return {
        "PAX-ADDRESS": key_id,
        "PAX-TIMESTAMP": ts,
        "PAX-NONCE": n,
        "PAX-SIGNATURE": base64.b64encode(digest).decode("ascii"),
    }
