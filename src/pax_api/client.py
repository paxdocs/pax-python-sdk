"""Synchronous REST client for the PAX Trader Track API.

Auth modes (auto-detected):
    1. HMAC — pass ``api_key`` + ``secret`` + ``passphrase``. Every request
       signed with 5 POLY_* headers. Use for high-security trading bots.
    2. API Key — pass only ``api_key``. Sent via X-Api-Key header. Simple
       for read-only or low-risk M2M flows.
    3. Bearer — pass ``bearer_token``. Session-based. Browser/mobile only.

Environment:
    All ``env`` values resolve to the same canonical origin —
    ``https://api.predictasiax.com/v1``. Sandbox is a *tier* on the key
    (``tier=self_serve``), not a separate host. Pass a full ``base_url``
    to override.
"""

from __future__ import annotations

import json as _json
import os
import secrets
from typing import Any, Callable, Dict, List, Optional

import requests

from pax_api.auth import sign_request
from pax_api.errors import PaxError, build_error
from pax_api.retry import run_with_retry

__version__ = "2.5.1"  # keep in sync with __init__.py + pyproject.toml


# v2: sandbox is a tier on the key, not a separate host. All env aliases
# resolve to the same canonical origin.
_ENV_URLS = {
    "production": "https://api.predictasiax.com/v1",
    "prod":       "https://api.predictasiax.com/v1",
    "live":       "https://api.predictasiax.com/v1",
    "sandbox":    "https://api.predictasiax.com/v1",
    "test":       "https://api.predictasiax.com/v1",
}

DEFAULT_TIMEOUT = 30.0
DEFAULT_USER_AGENT = f"pax-api-python/{__version__}"


class PaxClient:
    """Synchronous PAX API client.

    Examples:
        Simple API-key read (mint an anonymous sandbox key first):

            >>> boot = PaxClient(api_key="anonymous")
            >>> key = boot.mint_sandbox_key(org_name="my-app")
            >>> print(key["api_key"])   # sk_live_..., shown ONCE — save it
            >>> client = PaxClient(api_key=key["api_key"])
            >>> client.list_markets(category="crypto", limit=10)

        HMAC-signed trade (production tier):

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
                    json_body: Optional[Dict[str, Any]] = None,
                    extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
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
        if extra_headers:
            headers.update(extra_headers)
        # Auto-inject Idempotency-Key for POST/PUT/PATCH/DELETE if not set by caller
        if method.upper() in ("POST", "PUT", "PATCH", "DELETE") and "Idempotency-Key" not in headers:
            headers["Idempotency-Key"] = "pax-sdk-" + secrets.token_hex(12)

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
                 json_body: Optional[Dict[str, Any]] = None,
                 extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        return run_with_retry(
            lambda: self._do_request(method, path, params=params, json_body=json_body,
                                     extra_headers=extra_headers),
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

    def place_orders_batch(self, orders: List[Dict[str, Any]]) -> Dict[str, Any]:
        """POST /v1/orders/batch — place up to 25 orders in one request (v2.1+).

        Each order dict uses server field names (market_id / outcome_id / side /
        order_type / size / price / client_order_id). Response contains a
        ``results`` array with one entry per input plus a ``summary`` — one
        bad order does not fail the whole batch, inspect ``results[i].ok``.
        Batch cap is env-tunable server-side (BATCH_ORDERS_MAX default 25);
        exceeding returns ``413 BATCH_TOO_LARGE``.
        """
        return self._request("POST", "/v1/orders/batch", json_body={"orders": orders})

    def cancel_orders_batch(self, order_ids: List[str]) -> Dict[str, Any]:
        """DELETE /v1/orders/batch — cancel up to 50 orders in one request (v2.1+).

        Response mirrors ``place_orders_batch`` shape. Batch cap env-tunable
        (BATCH_CANCEL_MAX default 50).
        """
        return self._request("DELETE", "/v1/orders/batch", json_body={"orderIds": order_ids})

    def estimate_fees(self, *, size: str, price: str,
                      market_id: Optional[str] = None,
                      side: Optional[str] = None,
                      action: Optional[str] = None,
                      vip_discount: Optional[float] = None,
                      sharp_multiplier: Optional[float] = None,
                      is_mint_taker: bool = False,
                      is_amm_maker: bool = False,
                      acquisition_builder_id: Optional[str] = None,
                      execution_builder_id: Optional[str] = None,
                      operator_id: Optional[str] = None,
                      market_creator_id: Optional[str] = None) -> Dict[str, Any]:
        """GET /v1/fees/estimate — pre-trade 5-actor split preview (v2.1+).

        Returns the same ``fee`` block shape as post-trade responses (splits +
        attribution + breakdown + ledger_preview). Powered server-side by
        ``lib/fiveActorFees`` — env-tunable bps flow through automatically.
        Polymarket has no equivalent endpoint.
        """
        params: Dict[str, Any] = {"size": str(size), "price": str(price)}
        if market_id is not None:              params["market_id"] = market_id
        if side is not None:                   params["side"] = side
        if action is not None:                 params["action"] = action
        if vip_discount is not None:           params["vip_discount"] = str(vip_discount)
        if sharp_multiplier is not None:       params["sharp_multiplier"] = str(sharp_multiplier)
        if is_mint_taker:                      params["is_mint_taker"] = "1"
        if is_amm_maker:                       params["is_amm_maker"] = "1"
        if acquisition_builder_id is not None: params["acquisition_builder_id"] = acquisition_builder_id
        if execution_builder_id is not None:   params["execution_builder_id"] = execution_builder_id
        if operator_id is not None:            params["operator_id"] = operator_id
        if market_creator_id is not None:      params["market_creator_id"] = market_creator_id
        return self._request("GET", "/v1/fees/estimate", params=params)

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

    # ── Sandbox mint + Builder applications (anonymous, no auth) ────────────
    def mint_sandbox_key(self, org_name: str, contact_email: Optional[str] = None) -> Dict[str, Any]:
        """POST /v1/sandbox-keys — mint an anonymous sk_live_ key tagged
        tier=self_serve with $10/order + $100/day notional caps. The response
        contains ``api_key`` shown ONCE — save it immediately."""
        body: Dict[str, Any] = {"org_name": org_name}
        if contact_email is not None:
            body["contact_email"] = contact_email
        return self._request("POST", "/v1/sandbox-keys", json_body=body)

    def apply(self, track: str, *, org: Optional[str] = None, email: Optional[str] = None,
              url: Optional[str] = None, description: Optional[str] = None) -> Dict[str, Any]:
        """POST /v1/apply — apply for a Builder track (``genesis`` / ``self_serve``
        / ``rfb-japan-app`` / ``rfb-ai-agent`` / ``rfb-telegram-bot`` /
        ``rfb-news-media`` / ``rfb-sports`` / ``rfb-election`` / ``rfb-terminal``
        / ``rfb-mm-stack`` / ``data`` / ``app`` / ``agent`` / ``distribution`` /
        ``market`` / ``liquidity`` / ``oracle`` / ``reviewer`` / ``operator`` /
        ``institutional``). Auto-approve tracks return ``api_key`` immediately;
        ``genesis`` and ``institutional`` queue for human review."""
        body: Dict[str, Any] = {"track": track}
        if org is not None: body["org"] = org
        if email is not None: body["email"] = email
        if url is not None: body["url"] = url
        if description is not None: body["description"] = description
        return self._request("POST", "/v1/apply", json_body=body)

    # ── Public audit verifier (v2.2+, no-auth read-only) ────────────────────
    def audit_status(self) -> Dict[str, Any]:
        """GET /v1/audit/status — event/batch counts + latest anchor lag."""
        return self._request("GET", "/v1/audit/status")

    def audit_latest_batch(self) -> Dict[str, Any]:
        """GET /v1/audit/batches/latest — most recent Merkle batch metadata."""
        return self._request("GET", "/v1/audit/batches/latest")

    def audit_batch(self, batch_num: int) -> Dict[str, Any]:
        """GET /v1/audit/batches/{num} — inspect any batch by batch_num."""
        return self._request("GET", f"/v1/audit/batches/{int(batch_num)}")

    def audit_event(self, seq: int) -> Dict[str, Any]:
        """GET /v1/audit/events/{seq} — inspect a single hash-chained event."""
        return self._request("GET", f"/v1/audit/events/{int(seq)}")

    def audit_proof(self, seq: int) -> Dict[str, Any]:
        """GET /v1/audit/proof/{seq} — Merkle inclusion proof for an event.

        Returns ``merkle_proof`` (sibling hashes) that proves the event is in
        its batch's ``merkle_root``. Use ``verify_merkle_proof()`` to verify.
        """
        return self._request("GET", f"/v1/audit/proof/{int(seq)}")

    def audit_anchor(self, batch_num: int) -> Dict[str, Any]:
        """GET /v1/audit/anchor/{num} — resolve batch → external anchor URL."""
        return self._request("GET", f"/v1/audit/anchor/{int(batch_num)}")

    @staticmethod
    def verify_merkle_proof(leaf: str, root: str, proof: List[str]) -> bool:
        """Verify a Merkle inclusion proof locally — no PAX call needed.

        Sorted-pair SHA-256 over the RAW 32-byte digests (identical to the
        server-side batcher). Each hex leaf/sibling is decoded to its raw
        bytes, the pair is sorted by byte value, the raw bytes are concatenated
        and hashed with SHA-256 — hashing the hex STRINGS instead gives the
        wrong root. This is OpenZeppelin-style sorted-pair ordering but hashed
        with SHA-256, NOT keccak256: stock ``MerkleProof.verify`` hashes with
        keccak256 and will not match these roots. On-chain, verify with a
        SHA-256 sorted-pair verifier (``sha256(abi.encodePacked(a, b))``).
        """
        import hashlib
        h = bytes.fromhex(leaf)
        for sibling in proof:
            s = bytes.fromhex(sibling)
            a, b = (h, s) if h <= s else (s, h)
            h = hashlib.sha256(a + b).digest()
        return h.hex() == root

    def get_application(self, application_code: str) -> Dict[str, Any]:
        """GET /v1/apply/{code} — check application review status."""
        return self._request("GET", f"/v1/apply/{application_code}")

    # ── Revenue / settle (v2.4+) ─────────────────────────────────────────────
    def settle_self(self, *, address: str, asset: str = "USDT",
                    network: str = "polygon", min_amount: float = 0) -> Dict[str, Any]:
        """POST /v1/builders/me/settle — builder self-serve claim of accrued
        execution_builder + acquisition_builder fees. Creates a withdrawal_state
        row; existing pipeline delivers USDT to the provided address.
        Requires api-key auth (uses the caller's user_id as builder identity).
        """
        return self._request("POST", "/v1/builders/me/settle",
                             json_body={"address": address, "asset": asset,
                                        "network": network, "min_amount": min_amount})

    def admin_settle_builder(self, user_id: str, *, address: str, asset: str = "USDT",
                             network: str = "polygon", min_amount: float = 0,
                             admin_key: Optional[str] = None) -> Dict[str, Any]:
        """POST /v1/admin/builders/{user_id}/settle — admin claim of a specific
        builder's earnings. Requires X-Admin-Key (pass via admin_key arg or
        env ADMIN_HEALTH_TOKEN)."""
        headers = {"X-Admin-Key": admin_key or os.environ.get("ADMIN_HEALTH_TOKEN", "")}
        return self._request("POST", f"/v1/admin/builders/{user_id}/settle",
                             json_body={"address": address, "asset": asset,
                                        "network": network, "min_amount": min_amount},
                             extra_headers=headers)

    def admin_settle_creator(self, user_id: str, *, address: str, asset: str = "USDT",
                             network: str = "polygon", min_amount: float = 0,
                             admin_key: Optional[str] = None) -> Dict[str, Any]:
        """POST /v1/admin/creators/{user_id}/settle — admin claim of a specific
        market creator's FEE_MARKET_CREATOR earnings. Requires X-Admin-Key."""
        headers = {"X-Admin-Key": admin_key or os.environ.get("ADMIN_HEALTH_TOKEN", "")}
        return self._request("POST", f"/v1/admin/creators/{user_id}/settle",
                             json_body={"address": address, "asset": asset,
                                        "network": network, "min_amount": min_amount},
                             extra_headers=headers)

    # ── Helpers ──────────────────────────────────────────────────────────────
    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "PaxClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
