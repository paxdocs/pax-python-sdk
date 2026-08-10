"""Synchronous REST client for the PAX Trader Track API.

Auth modes (auto-detected):
    1. HMAC — pass ``api_key`` + ``secret`` + ``passphrase``. Every request
       signed with 5 POLY_* headers. Use for high-security trading bots.
    2. API Key — pass only ``api_key``. Sent via X-Api-Key header. Simple
       for read-only or low-risk M2M flows.
    3. Bearer — pass ``bearer_token``. Session-based. Browser/mobile only.

Environment:
    ``env="production"`` (default) → https://predictasiax.com/api
    ``env="sandbox"``              → https://sandbox.predictasiax.com/api
    Pass a full ``base_url`` to override.
"""

from __future__ import annotations

import json as _json
from typing import Any, Callable, Dict, List, Optional

import requests

from pax_api.auth import sign_request
from pax_api.errors import PaxError, build_error
from pax_api.retry import run_with_retry

__version__ = "1.0.0"  # keep in sync with __init__.py + pyproject.toml


_ENV_URLS = {
    "production": "https://predictasiax.com/api",
    "prod": "https://predictasiax.com/api",
    "live": "https://predictasiax.com/api",
    "sandbox": "https://sandbox.predictasiax.com/api",
    "test": "https://sandbox.predictasiax.com/api",
}

DEFAULT_TIMEOUT = 30.0
DEFAULT_USER_AGENT = f"pax-api-python/{__version__}"


class PaxClient:
    """Synchronous PAX API client.

    Examples:
        Simple API-key read:

            >>> client = PaxClient(api_key="sk_test_...", env="sandbox")
            >>> client.list_markets(category="crypto", limit=10)

        HMAC-signed trade:

            >>> client = PaxClient(
            ...     api_key="sk_live_...",
            ...     secret="<32-bytes hex>",
            ...     passphrase="<passphrase>",
            ... )
            >>> client.place_order(market_id="m_...", outcome_id="yes",
            ...                    side="buy", order_type="market", size="100")

        Session bearer (rare — browser/mobile):

            >>> client = PaxClient(bearer_token="<session token>")
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        secret: Optional[str] = None,
        passphrase: Optional[str] = None,
        bearer_token: Optional[str] = None,
        env: str = "production",
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = 5,
        user_agent: Optional[str] = None,
    ) -> None:
        if not (api_key or bearer_token):
            raise ValueError("Provide api_key or bearer_token")
        if secret and not passphrase:
            raise ValueError("Provide passphrase together with secret for HMAC")

        self.api_key = api_key
        self.secret = secret
        self.passphrase = passphrase
        self.bearer_token = bearer_token
        self.base_url = (base_url or _ENV_URLS.get(env.lower()) or _ENV_URLS["production"]).rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": self.user_agent, "Accept": "application/json"})

    # ── low-level request plumbing ──────────────────────────────────────────
    def _headers_for(self, method: str, path_with_query: str, body: str) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        if body:
            headers["Content-Type"] = "application/json"
        if self.secret and self.passphrase and self.api_key:
            # HMAC — path must NOT include /api prefix if base_url already includes /api.
            # Server signs against the URL path AFTER /api. We strip /api if present.
            sig_path = path_with_query
            headers.update(sign_request(method, sig_path, body, self.api_key, self.secret, self.passphrase))
        elif self.api_key:
            headers["X-Api-Key"] = self.api_key
        elif self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        return headers

    def _do_request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,
                    json_body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = self.base_url + path
        body = _json.dumps(json_body, separators=(",", ":"), sort_keys=False) if json_body is not None else ""
        # Reconstruct path+query for signing to match what server sees
        # (requests will apply params to URL — replicate here for signature)
        path_for_sig = path
        if params:
            from urllib.parse import urlencode
            qs = urlencode(params, doseq=True)
            if qs:
                path_for_sig = f"{path}?{qs}"
        headers = self._headers_for(method, path_for_sig, body)

        resp = self._session.request(
            method=method,
            url=url,
            params=params,
            data=body if body else None,
            headers=headers,
            timeout=self.timeout,
            allow_redirects=False,
        )
        try:
            payload = resp.json()
        except ValueError:
            payload = {"ok": False, "error": {"code": "MALFORMED_RESPONSE", "message": resp.text[:300]}}

        if resp.status_code >= 400 or (isinstance(payload, dict) and payload.get("ok") is False):
            retry_after = resp.headers.get("Retry-After")
            retry_after_i: Optional[int] = None
            try:
                retry_after_i = int(retry_after) if retry_after is not None else None
            except (TypeError, ValueError):
                retry_after_i = None
            raise build_error(resp.status_code, payload, retry_after=retry_after_i)
        return payload

    def _request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None,
                 json_body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return run_with_retry(
            lambda: self._do_request(method, path, params=params, json_body=json_body),
            max_attempts=self.max_retries,
        )

    # ── Discovery ────────────────────────────────────────────────────────────
    def list_markets(self, category: Optional[str] = None, market_type: Optional[str] = None,
                     status: Optional[str] = None, cursor: Optional[str] = None,
                     limit: int = 50) -> Dict[str, Any]:
        """List active markets. Public — no auth strictly required.

        Args:
            category: e.g. "crypto", "sports", "politics".
            market_type: "fast" | "normal" | "creator".
            status: "active" | "locked" | "settling".
            cursor: Opaque pagination cursor from previous ``meta.next_cursor``.
            limit: 1-500 (default 50).
        """
        params: Dict[str, Any] = {"limit": max(1, min(500, limit))}
        if category:
            params["category"] = category
        if market_type:
            params["market_type"] = market_type
        if status:
            params["status"] = status
        if cursor:
            params["cursor"] = cursor
        return self._request("GET", "/v1/markets", params=params)

    def get_market(self, market_id: str) -> Dict[str, Any]:
        """Get one market's detail (envelope with ``data`` containing Market)."""
        return self._request("GET", f"/v1/markets/{market_id}")

    def list_templates(self, category: Optional[str] = None,
                       market_type: Optional[str] = None) -> Dict[str, Any]:
        """List active market templates."""
        params: Dict[str, Any] = {}
        if category:
            params["category"] = category
        if market_type:
            params["market_type"] = market_type
        return self._request("GET", "/v1/markets/templates", params=params or None)

    def get_health(self) -> Dict[str, Any]:
        """API health check."""
        return self._request("GET", "/v1/health")

    # ── Market Data ──────────────────────────────────────────────────────────
    def get_candles(self, market_id: str, outcome_id: str, interval: str = "1m",
                    from_ms: Optional[int] = None, to_ms: Optional[int] = None,
                    limit: int = 500) -> Dict[str, Any]:
        """OHLCV candles for a market outcome's price history.

        Args:
            interval: "1m" | "5m" | "15m" | "30m" | "1h" | "4h" | "1d".
        """
        params: Dict[str, Any] = {"outcome_id": outcome_id, "interval": interval,
                                  "limit": max(1, min(500, limit))}
        if from_ms is not None:
            params["from_ms"] = from_ms
        if to_ms is not None:
            params["to_ms"] = to_ms
        return self._request("GET", f"/v1/candles/{market_id}", params=params)

    def get_orderbook(self, market_id: str, outcome_id: str, depth: int = 20) -> Dict[str, Any]:
        """Top-of-book depth snapshot."""
        return self._request("GET", f"/v1/orderbook/{market_id}",
                             params={"outcome_id": outcome_id, "depth": max(1, min(100, depth))})

    def get_trades(self, market_id: str, outcome_id: Optional[str] = None,
                   cursor: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        """Recent public trades tape for a market."""
        params: Dict[str, Any] = {"limit": max(1, min(500, limit))}
        if outcome_id:
            params["outcome_id"] = outcome_id
        if cursor:
            params["cursor"] = cursor
        return self._request("GET", f"/v1/trades/{market_id}", params=params)

    # ── Account ──────────────────────────────────────────────────────────────
    def get_account(self) -> Dict[str, Any]:
        """Get authenticated account snapshot."""
        return self._request("GET", "/v1/account")

    def get_positions(self) -> Dict[str, Any]:
        """List open positions for the authenticated account."""
        return self._request("GET", "/v1/account/positions")

    def get_orders(self, status: Optional[str] = None, cursor: Optional[str] = None,
                   limit: int = 50) -> Dict[str, Any]:
        """List orders (active + recent)."""
        params: Dict[str, Any] = {"limit": max(1, min(500, limit))}
        if status:
            params["status"] = status
        if cursor:
            params["cursor"] = cursor
        return self._request("GET", "/v1/account/orders", params=params)

    def get_own_trades(self, cursor: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
        """List own trade fills."""
        params: Dict[str, Any] = {"limit": max(1, min(500, limit))}
        if cursor:
            params["cursor"] = cursor
        return self._request("GET", "/v1/account/trades", params=params)

    # ── Trading ──────────────────────────────────────────────────────────────
    def place_order(self, market_id: str, outcome_id: str, side: str, order_type: str,
                    size: str, price: Optional[str] = None,
                    client_order_id: Optional[str] = None) -> Dict[str, Any]:
        """Place an order. Engine-agnostic (server routes to AMM or CLOB).

        Args:
            side: "buy" | "sell".
            order_type: "market" | "limit". ``price`` required if limit.
            size: Decimal string (e.g. "100" or "0.5").
            price: Required when order_type=limit. Decimal string.
            client_order_id: Idempotency key — retry-safe within 24h.
        """
        body: Dict[str, Any] = {
            "market_id": market_id, "outcome_id": outcome_id,
            "side": side, "order_type": order_type, "size": str(size),
        }
        if price is not None:
            body["price"] = str(price)
        if client_order_id:
            body["client_order_id"] = client_order_id
        return self._request("POST", "/v1/orders", json_body=body)

    def cancel_order(self, order_id: str) -> Dict[str, Any]:
        """Cancel an open order."""
        return self._request("DELETE", f"/v1/orders/{order_id}")

    def create_market(self, template_id: str, params: Dict[str, Any],
                      creator_metadata: Optional[Dict[str, Any]] = None,
                      idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Create a market from a template. Deterministic ID — idempotent."""
        body: Dict[str, Any] = {"template_id": template_id, "params": params}
        if creator_metadata:
            body["creator_metadata"] = creator_metadata
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        return self._request("POST", "/v1/markets", json_body=body)

    # ── Keys ─────────────────────────────────────────────────────────────────
    def create_api_key(self, name: str = "default", scopes: Optional[List[str]] = None) -> Dict[str, Any]:
        """Mint a new API key. Requires session bearer auth."""
        body = {"name": name, "scopes": scopes or ["read"]}
        return self._request("POST", "/v1/keys", json_body=body)

    def list_api_keys(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/keys")

    def revoke_api_key(self, key_id: str) -> Dict[str, Any]:
        return self._request("DELETE", f"/v1/keys/{key_id}")

    # ── Sandbox (returns 404 SANDBOX_ONLY on production) ────────────────────
    def faucet(self) -> Dict[str, Any]:
        """Mint 10,000 test USDT to your sandbox account. Rate-limited to 1/hour/key."""
        return self._request("POST", "/v1/sandbox/faucet")

    def reset(self) -> Dict[str, Any]:
        """Wipe your sandbox positions, cancel orders, reset balance to 0."""
        return self._request("POST", "/v1/sandbox/reset")

    def mock_oracle(self, market_id: str, winning_outcome_id: str) -> Dict[str, Any]:
        """Force-settle a sandbox market to a chosen outcome (bypasses real oracle)."""
        return self._request("POST", "/v1/sandbox/mock-oracle",
                             json_body={"market_id": market_id, "winning_outcome_id": winning_outcome_id})

    # ── Helpers ──────────────────────────────────────────────────────────────
    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "PaxClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
