"""HMAC signing helpers — Polymarket-compatible 5-header pattern.

Signature construction:
    message = timestamp_ms + method_upper + path + body
    signature = base64(HMAC-SHA256(secret, message))

Headers sent:
    POLY_ACCESS_KEY: <key_id>
    POLY_TIMESTAMP:  <ms epoch>
    POLY_PASSPHRASE: <passphrase>
    POLY_SIGNATURE:  <base64 sig>

Server rejects with 401 INVALID_SIGNATURE if timestamp is more than
±30 seconds from server clock. Sync your machine via NTP.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from typing import Dict, Optional


def sign_request(
    method: str,
    path: str,
    body: str,
    key_id: str,
    secret: str,
    passphrase: str,
    timestamp_ms: Optional[int] = None,
) -> Dict[str, str]:
    """Build the 5 POLY_* headers for an HMAC-signed request.

    Args:
        method: HTTP method (GET/POST/DELETE/etc.). Case-normalized to upper.
        path: URL path INCLUDING leading slash and query string, e.g.
            ``/v1/markets?category=crypto``.
        body: Raw request body as string (empty string for GET/DELETE
            without body). Must be the exact bytes sent on the wire.
        key_id: Your ``sk_live_*`` or ``sk_test_*`` key ID.
        secret: HMAC secret (hex string) obtained at key mint time.
        passphrase: Passphrase obtained at key mint time.
        timestamp_ms: Override timestamp for testing. Defaults to now.

    Returns:
        Dict of 5 headers to merge into the request.
    """
    ts = str(timestamp_ms if timestamp_ms is not None else int(time.time() * 1000))
    method_u = method.upper()
    message = ts + method_u + path + (body or "")
    digest = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    signature = base64.b64encode(digest).decode("ascii")
    return {
        "POLY_ACCESS_KEY": key_id,
        "POLY_TIMESTAMP": ts,
        "POLY_PASSPHRASE": passphrase,
        "POLY_SIGNATURE": signature,
    }


def build_message(method: str, path: str, body: str, timestamp_ms: int) -> str:
    """Return the canonical signing message (exposed for debugging)."""
    return f"{timestamp_ms}{method.upper()}{path}{body or ''}"
