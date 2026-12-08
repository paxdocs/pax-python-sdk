"""Synchronous REST client for the PAX API gateway (https://api.predictasiax.com).

Credentials (pick one):
    1. ``api_key="sk_live_..."`` — sent as ``Authorization: Bearer sk_live_...``.
    2. ``api_key="sk_live_..."`` + ``key_id="api_..."`` — HMAC request signing
       with the four ``PAX-*`` headers (see ``pax_api.auth``); the key never
       travels on the wire.
    3. ``bearer_token="..."`` — session / OAuth access token.
    No credentials: only the public endpoints work (health, order book, price
    history, audit log, sandbox-key mint, apply).

The base URL is the origin only; every method adds the ``/v1/...`` path. A
``base_url`` ending in ``/v1`` is accepted and normalised.
"""

from __future__ import annotations

import json as _json
import re
import secrets
import threading
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import quote, urlencode, urlsplit

import requests

from pax_api import audit as _audit
from pax_api import webhooks as _webhooks
from pax_api.auth import sign_request
from pax_api.errors import PaxError, build_error
from pax_api.retry import run_with_retry
from pax_api.wait import FINAL_ORDER_STATUSES, normalize_order_status, wait_loop

__version__ = "3.4.2"  # keep in sync with __init__.py + pyproject.toml

DEFAULT_BASE_URL = "https://api.predictasiax.com"
DEFAULT_TIMEOUT = 30.0
DEFAULT_USER_AGENT = f"pax-api-python/{__version__}"
_API_KEY_PREFIXES = ("sk_live_", "sk_test_", "pax_")
_MUTATING = ("POST", "PUT", "PATCH", "DELETE")


MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB


def _is_loopback(host: Optional[str]) -> bool:
    h = (host or "").lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1") or h.endswith(".localhost")


def _normalize_base_url(url: str) -> str:
    """Strip a trailing ``/v1`` and refuse plaintext transport.

    The API key travels in every request, so ``http://`` is only accepted for a
    loopback host (local development against a stub server).
    """
    u = url.strip().rstrip("/")
    if u.endswith("/v1"):
        u = u[: -len("/v1")]
    parts = urlsplit(u)
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url may not carry credentials; got a URL with user info")
    # Request paths are appended to base_url as text: a query or fragment would swallow them.
    if parts.query or parts.fragment or "?" in u or "#" in u:
        raise ValueError("base_url may not carry a query or fragment; got %r" % url)
    if parts.scheme == "https" and parts.netloc:
        return u
    if parts.scheme == "http" and _is_loopback(parts.hostname):
        return u
    raise ValueError(
        "base_url must use https:// (http:// is accepted only for localhost); got %r" % url
    )


def _index(value: Any, name: str, minimum: int) -> int:
    """A path segment that must be an integer (``bool`` and ``float`` are refused, not coerced)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError("%s must be an integer >= %d; got %r" % (name, minimum, value))
    return value


def _seg(value: str) -> str:
    return quote(str(value), safe="")


def _data(resp: Any) -> Any:
    """The ``data`` member of an envelope (the response itself if it has none)."""
    if isinstance(resp, dict) and "data" in resp:
        return resp["data"]
    return resp


def _placed_order_id(order: Any) -> str:
    """The order id in a ``place_order`` response (envelope or its ``data``), or the id itself."""
    if not isinstance(order, Mapping):
        return str(order or "")
    inner = order.get("data")
    src: Mapping[str, Any] = inner if isinstance(inner, Mapping) else order
    n = src.get("order")
    nested: Mapping[str, Any] = n if isinstance(n, Mapping) else {}
    a = order.get("attribution")
    attribution: Mapping[str, Any] = a if isinstance(a, Mapping) else {}
    for v in (src.get("order_id"), src.get("orderId"), src.get("id"), nested.get("id"),
              nested.get("order_id"), attribution.get("order_id")):
        if v:
            return str(v)
    return ""


def _new_idempotency_key() -> str:
    return "pax-sdk-" + secrets.token_hex(12)


class PaxClient:
    """Synchronous PAX API client.

    Examples:
        Public reads, no key:

            >>> pax = PaxClient()
            >>> pax.audit_status()

        Mint a sandbox key (shown once), then use it:

            >>> key = PaxClient().mint_sandbox_key(org_name="my-app")
            >>> pax = PaxClient(api_key=key["data"]["api_key"])

        HMAC signing:

            >>> pax = PaxClient(api_key="sk_live_...", key_id="api_...")
            >>> pax.place_order(market_id="...", side="yes", price="0.42", size="10")
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        key_id: Optional[str] = None,
        bearer_token: Optional[str] = None,
        env: str = "production",
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = 5,
        user_agent: Optional[str] = None,
        secret: Optional[str] = None,
        passphrase: Optional[str] = None,
    ) -> None:
        if secret is not None or passphrase is not None:
            raise ValueError(
                "secret/passphrase are not part of the PAX API. For HMAC signing pass "
                "api_key='sk_live_...' (the HMAC key) and key_id='api_...' (sent as PAX-ADDRESS)."
            )
        if api_key == "anonymous":  # 2.x idiom for unauthenticated calls
            api_key = None
        if api_key is not None and not api_key.startswith(_API_KEY_PREFIXES):
            raise ValueError("api_key must start with sk_live_, sk_test_ or pax_")
        if key_id is not None and not api_key:
            raise ValueError("key_id (HMAC) needs api_key='sk_live_...' as the signing key")
        if api_key and bearer_token:
            raise ValueError("Pass either api_key or bearer_token, not both")
        del env  # one host for every environment; sandbox is a tier on the key

        self.api_key = api_key
        self.key_id = key_id
        self.bearer_token = bearer_token
        self.base_url = _normalize_base_url(base_url or DEFAULT_BASE_URL)
        self.timeout = timeout
        self.max_retries = max(1, int(max_retries))
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": self.user_agent, "Accept": "application/json"})

    @property
    def auth_mode(self) -> str:
        if self.api_key and self.key_id:
            return "hmac"
        if self.api_key:
            return "api_key"
        if self.bearer_token:
            return "bearer"
        return "none"

    # ── request plumbing ────────────────────────────────────────────────────
    def _auth_headers(self, method: str, path_with_query: str, body: str) -> Dict[str, str]:
        mode = self.auth_mode
        if mode == "hmac":
            assert self.key_id and self.api_key
            return sign_request(method, path_with_query, body, self.key_id, self.api_key)
        if mode == "api_key":
            return {"Authorization": f"Bearer {self.api_key}"}
        if mode == "bearer":
            return {"Authorization": f"Bearer {self.bearer_token}"}
        return {}

    def _do_request(self, method: str, path_with_query: str, body: str,
                    headers: Dict[str, str]) -> Any:
        # Auth headers are rebuilt on every attempt: HMAC needs a fresh nonce
        # and timestamp, while the Idempotency-Key in ``headers`` stays fixed.
        h = dict(headers)
        h.update(self._auth_headers(method, path_with_query, body))
        resp = self._session.request(
            method=method,
            url=self.base_url + path_with_query,
            data=body.encode("utf-8") if body else None,
            headers=h,
            timeout=self.timeout,
            allow_redirects=False,
            stream=True,
        )
        # Bounded read: a hostile or broken upstream cannot make the client buffer an
        # unbounded body (the default would read it all into memory before parsing).
        raw = bytearray()
        try:
            for chunk in resp.iter_content(chunk_size=65536):
                raw.extend(chunk)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise PaxError(
                        "RESPONSE_TOO_LARGE",
                        "response body exceeds %d bytes" % MAX_RESPONSE_BYTES,
                        resp.status_code,
                    )
        finally:
            resp.close()
        text = raw.decode(resp.encoding or "utf-8", errors="replace")
        try:
            payload: Any = _json.loads(text) if text else None
        except ValueError:
            payload = {"ok": False, "error": {"code": "MALFORMED_RESPONSE", "message": text[:300]}}

        if 300 <= resp.status_code < 400:
            # Redirects are not followed (the credential would go with them); a 3xx is not
            # a result either, so it must not come back to the caller as data.
            raise PaxError(
                "UNEXPECTED_REDIRECT",
                "HTTP %d redirect refused" % resp.status_code,
                resp.status_code,
            )
        # An envelope carrying only an error (no data, ok not true) is an error whatever
        # the status code says.
        is_error_envelope = isinstance(payload, dict) and (
            payload.get("ok") is False
            or (resp.status_code >= 400 and "error" in payload)
            or (payload.get("error") is not None and payload.get("ok") is not True and "data" not in payload)
        )
        if resp.status_code >= 400 or resp.status_code < 200 or is_error_envelope:
            if not isinstance(payload, dict):
                payload = {"ok": False, "error": {"code": "HTTP_%d" % resp.status_code, "message": str(payload)[:300]}}
            retry_after = resp.headers.get("Retry-After")
            try:
                retry_after_i: Optional[int] = int(retry_after) if retry_after is not None else None
            except (TypeError, ValueError):
                retry_after_i = None
            raise build_error(resp.status_code, payload, retry_after=retry_after_i)
        return payload

    def _request(self, method: str, path: str, params: Optional[Mapping[str, Any]] = None,
                 json_body: Optional[Any] = None, idempotency_key: Optional[str] = None,
                 extra_headers: Optional[Mapping[str, str]] = None) -> Any:
        method = method.upper()
        clean = {k: v for k, v in (params or {}).items() if v is not None}
        qs = urlencode(clean, doseq=True)
        path_with_query = f"{path}?{qs}" if qs else path
        body = _json.dumps(json_body, separators=(",", ":")) if json_body is not None else ""
        headers: Dict[str, str] = {}
        if body:
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        if method in _MUTATING and "Idempotency-Key" not in headers:
            # One key per logical call, reused by every retry of that call.
            headers["Idempotency-Key"] = idempotency_key or _new_idempotency_key()
        return run_with_retry(
            lambda: self._do_request(method, path_with_query, body, headers),
            max_attempts=self.max_retries,
        )

    # ── health / discovery ───────────────────────────────────────────────────
    def get_health(self) -> Any:
        """GET /v1/health."""
        return self._request("GET", "/v1/health")

    def list_markets(self, **params: Any) -> Any:
        """GET /v1/markets. Extra keyword arguments are sent as query parameters."""
        return self._request("GET", "/v1/markets", params=params)

    def get_market(self, market_id: str) -> Any:
        """GET /v1/markets/{id}."""
        return self._request("GET", f"/v1/markets/{_seg(market_id)}")

    def list_templates(self, **params: Any) -> Any:
        """GET /v1/markets/templates."""
        return self._request("GET", "/v1/markets/templates", params=params)

    def list_categories(self) -> Any:
        """GET /v1/markets/categories."""
        return self._request("GET", "/v1/markets/categories")

    # ── market data (public) ─────────────────────────────────────────────────
    def get_orderbook(self, market_id: str) -> Any:
        """GET /v1/markets/{id}/orderbook — current book snapshot."""
        return self._request("GET", f"/v1/markets/{_seg(market_id)}/orderbook")

    def get_price_history(self, market_id: str, range: str = "1d") -> Any:  # noqa: A002
        """GET /v1/markets/{id}/price-history — ``range`` is 1h|6h|1d|7d|30d|90d."""
        return self._request("GET", f"/v1/markets/{_seg(market_id)}/price-history", params={"range": range})

    def get_resolution(self, market_id: str) -> Any:
        """GET /v1/markets/{id}/resolution — resolver verdict and evidence."""
        return self._request("GET", f"/v1/markets/{_seg(market_id)}/resolution")

    def quote(self, market_id: str, side: str, action: str = "buy",
              amount: Any = None, shares: Any = None) -> Any:
        """GET /v1/markets/{id}/quote — price an order without placing it (public).

        A buy takes ``amount`` (USDT to spend), a sell takes ``shares``. ``data.fill`` has
        ``shares``, ``avg_price``, ``total_usdt`` (fee included), ``fee_usdt``, ``best_price``,
        ``worst_price`` and ``filled_all`` (False when the book cannot fill the whole size);
        it is ``None`` when nothing can be filled.

            >>> q = PaxClient().quote(market_id, side="yes", amount=25)["data"]
        """
        side = str(side).lower()
        action = str(action).lower()
        if side not in ("yes", "no"):
            raise ValueError("quote: side must be 'yes' or 'no'")
        if action not in ("buy", "sell"):
            raise ValueError("quote: action must be 'buy' or 'sell'")
        params: Dict[str, Any] = {"side": side, "action": action}
        if action == "buy":
            if amount is None or not float(amount) > 0:
                raise ValueError("quote: a buy needs amount (USDT) > 0")
            params["amount"] = str(amount)
        else:
            if shares is None or not float(shares) > 0:
                raise ValueError("quote: a sell needs shares > 0")
            params["shares"] = str(shares)
        return self._request("GET", f"/v1/markets/{_seg(market_id)}/quote", params=params)

    def wait_for_settlement(self, market_id: str, timeout: Optional[float] = None,
                            poll_interval: float = 30.0,
                            stop: Optional[threading.Event] = None) -> Dict[str, Any]:
        """Poll GET /v1/markets/{id}/resolution until ``status`` is ``settled``; return its data
        (``settled_outcome``, ``settled_outcome_index``, ``settled_at_ms``).

        ``timeout`` in seconds (``None``: no limit; set ``stop`` to end the wait). Raises
        :class:`~pax_api.wait.PaxWaitTimeoutError` / :class:`~pax_api.wait.PaxWaitAbortedError`.
        429, 5xx and connection errors keep the wait going; any other error is raised.
        """
        def read() -> Tuple[Any, bool]:
            res = _data(self.get_resolution(market_id))
            done = isinstance(res, dict) and str(res.get("status") or "").lower() == "settled"
            return res, done

        res: Dict[str, Any] = wait_loop("market %s settlement" % market_id, read,
                                        max(1.0, float(poll_interval)), timeout, stop)
        return res

    # ── account (scope portfolio:read / orders:read) ─────────────────────────
    def get_balance(self) -> Any:
        """GET /v1/balance."""
        return self._request("GET", "/v1/balance")

    def get_portfolio(self, **params: Any) -> Any:
        """GET /v1/portfolio — positions plus balances."""
        return self._request("GET", "/v1/portfolio", params=params)

    def get_positions(self) -> Any:
        """GET /v1/positions."""
        return self._request("GET", "/v1/positions")

    def create_ws_token(self) -> Any:
        """POST /v1/ws/token — single-use WebSocket sign-in token (scope orders:read).

        Valid 15 minutes, works once. Send it as ``{"method":"AUTH","token":...}`` on
        wss://predictasiax.com/ws; the socket is then bound to this credential's
        account and receives its order events (``user_orders_update``). Response:
        ``{"ok": true, "data": {"token", "expires_in", "expires_at_ms"}}``.
        """
        return self._request("POST", "/v1/ws/token", json_body={})

    def get_orders(self, **params: Any) -> Any:
        """GET /v1/orders — the caller's orders, newest first.

        Filters: ``status`` (one of, or a comma list / sequence of, open, partially_filled,
        filled, cancelled, expired, rejected), ``market_id``, ``from_ms`` / ``to_ms`` (creation
        time), ``cursor`` (``data.next_cursor`` of the previous page, set when a page is full),
        ``limit`` (1..200, default 50), ``on_behalf_of`` (a connected user's ``account_ref``),
        ``subaccount_slot``.
        """
        st = params.get("status")
        if isinstance(st, (list, tuple, set, frozenset)):
            params["status"] = ",".join(str(x) for x in st)
        return self._request("GET", "/v1/orders", params=params)

    def wait_for_fill(self, order: Union[str, Mapping[str, Any]], market_id: Optional[str] = None,
                      until: str = "final", timeout: Optional[float] = 60.0,
                      poll_interval: Optional[float] = None, ws: Any = None,
                      stop: Optional[threading.Event] = None) -> Dict[str, Any]:
        """Wait until an order is filled or otherwise final; return it as read over REST.

            >>> placed = pax.place_order(market_id=m, side="yes", price="0.55", size="10")
            >>> r = pax.wait_for_fill(placed, market_id=m, timeout=30)
            >>> r["status"], r["filled_size"]

        Args:
            order: an order id, or the response (or its ``data``) of :meth:`place_order`.
            market_id: the order's market; narrows the lookup, pass it whenever you have it.
            until: ``"final"`` (filled, cancelled, expired or rejected) or ``"any_fill"``
                (also stop at the first partial fill).
            timeout: seconds (default 60; ``None`` or 0: no limit, use ``stop``).
            poll_interval: seconds between reads (default 2, or 10 when ``ws`` is given).
            ws: a connected :class:`~pax_api.ws_client.PaxWSClient` signed in for private
                events; a ``user_orders_update`` for this order ends the wait sooner.
            stop: a ``threading.Event``; setting it ends the wait.

        Returns ``{"order": {...}, "status": <normalized>, "filled_size": "<decimal>"}``. Raises
        :class:`~pax_api.wait.PaxWaitTimeoutError` (``last`` = last order seen) or
        :class:`~pax_api.wait.PaxWaitAbortedError`. 429, 5xx and connection errors keep the
        wait going; any other error is raised.
        """
        oid = _placed_order_id(order)
        if not oid:
            raise ValueError("wait_for_fill: an order id (or the result of place_order) is required")
        if until not in ("final", "any_fill"):
            raise ValueError("wait_for_fill: until must be 'final' or 'any_fill'")
        interval = max(0.25, float(poll_interval if poll_interval is not None else (10.0 if ws else 2.0)))

        def find() -> Optional[Dict[str, Any]]:
            cursor: Optional[str] = None
            for _ in range(3):
                page = _data(self.get_orders(market_id=market_id, limit=200, cursor=cursor)) or {}
                for row in page.get("orders") or []:
                    if str(row.get("id")) == oid:
                        hit: Dict[str, Any] = row
                        return hit
                cursor = page.get("next_cursor")
                if not cursor:
                    return None
            return None

        def read() -> Tuple[Any, bool]:
            row = find()
            if row is None:
                return None, False
            st = normalize_order_status(row.get("status"))
            try:
                filled = float(row.get("filled_size") or 0) > 0
            except (TypeError, ValueError):
                filled = False
            return row, st in FINAL_ORDER_STATUSES or (until == "any_fill" and filled)

        subscribe = None
        if ws is not None:
            def subscribe(wake: Callable[[], None]) -> Callable[[], None]:
                def handler(evt: Dict[str, Any]) -> None:
                    d = evt.get("data") or evt.get("payload") or evt
                    eid = None
                    if isinstance(d, Mapping):
                        eid = d.get("orderId") or d.get("order_id")
                    eid = eid or evt.get("orderId") or evt.get("order_id")
                    if eid is None or str(eid) == oid:
                        wake()
                ws.on("user_orders_update", handler)
                return lambda: ws.off("user_orders_update", handler)

        row = wait_loop("order %s" % oid, read, interval, timeout, stop, subscribe)
        return {"order": row, "status": normalize_order_status(row.get("status")),
                "filled_size": str(row.get("filled_size") if row.get("filled_size") is not None else "0")}

    def get_order_history(self, limit: Optional[int] = None, cursor: Optional[str] = None) -> Any:
        """GET /v1/orders/history — filled and cancelled orders."""
        return self._request("GET", "/v1/orders/history", params={"limit": limit, "cursor": cursor})

    # ── trading (scope orders:create / orders:cancel) ───────────────────────
    def place_order(self, market_id: str, side: str, price: Any, size: Any,
                    client_order_id: Optional[str] = None, funding_mode: Optional[str] = None,
                    idempotency_key: Optional[str] = None, *, on_behalf_of: Optional[str] = None,
                    subaccount_slot: Optional[int] = None, action: Optional[str] = None,
                    order_type: Optional[str] = None) -> Any:
        """POST /v1/orders — an order on one outcome (a limit buy unless told otherwise).

        Args:
            side: ``"yes"`` or ``"no"`` — the outcome.
            price: Limit price, 0.0001..0.9999 (decimal string or number). ``None`` only with
                ``order_type="market"``, which takes no price.
            action: ``"buy"`` (default) or ``"sell"`` (sells shares of the outcome you hold).
            order_type: ``"limit"`` (default), ``"market"``, ``"ioc"``, ``"fok"`` or ``"post_only"``.
            size: Shares (> 0).
            client_order_id: Engine-side dedupe key. Generated once per call when
                omitted, so a retried request can never place a second order.
            funding_mode: Optional, passed through as ``funding_mode``.
            idempotency_key: Optional Idempotency-Key header (generated if omitted).
            on_behalf_of: ``account_ref`` of a user connected to your app (scope ``trade``).
            subaccount_slot: Trade from one of your subaccount slots.
        """
        s = str(side).lower()
        if s not in ("yes", "no"):
            raise ValueError("side must be 'yes' or 'no' (the outcome)")
        act = None if action is None else str(action).lower()
        if act is not None and act not in ("buy", "sell"):
            raise ValueError("action must be 'buy' or 'sell'")
        ot = None if order_type is None else str(order_type).lower()
        if ot is not None and ot not in ("limit", "market", "ioc", "fok", "post_only"):
            raise ValueError("order_type must be limit, market, ioc, fok or post_only")
        if ot == "market" and price is not None:
            raise ValueError("a market order takes no price (use order_type='ioc' to bound the fill)")
        if ot != "market" and price is None:
            raise ValueError("price is required unless order_type is 'market'")
        body: Dict[str, Any] = {
            "market_id": market_id,
            "side": s,
            "size": str(size),
            "client_order_id": client_order_id or ("pax-sdk-" + secrets.token_hex(12)),
        }
        if ot != "market":
            body["price"] = str(price)
        if act is not None:
            body["action"] = act
        if ot is not None:
            body["order_type"] = ot
        if funding_mode is not None:
            body["funding_mode"] = funding_mode
        if subaccount_slot is not None:
            body["subaccount_slot"] = int(subaccount_slot)
        if on_behalf_of is not None:
            body["on_behalf_of"] = on_behalf_of
        return self._request("POST", "/v1/orders", json_body=body, idempotency_key=idempotency_key)

    def place_orders_batch(self, orders: Sequence[Mapping[str, Any]],
                           idempotency_key: Optional[str] = None) -> Any:
        """POST /v1/orders/batch — each order uses the ``place_order`` fields.

        A ``client_order_id`` is added to any order that lacks one.
        """
        wire: List[Dict[str, Any]] = []
        for o in orders:
            d = dict(o)
            d.setdefault("client_order_id", "pax-sdk-" + secrets.token_hex(12))
            wire.append(d)
        return self._request("POST", "/v1/orders/batch", json_body={"orders": wire},
                             idempotency_key=idempotency_key)

    def cancel_order(self, order_id: str, *, on_behalf_of: Optional[str] = None,
                     subaccount_slot: Optional[int] = None) -> Any:
        """DELETE /v1/orders/{id} — your order, a subaccount slot's, or a connected user's."""
        return self._request("DELETE", f"/v1/orders/{_seg(order_id)}",
                             params={"on_behalf_of": on_behalf_of, "subaccount_slot": subaccount_slot})

    def cancel_all_orders(self, market_id: Optional[str] = None) -> Any:
        """POST /v1/orders/cancel-all — every resting order, or one market's."""
        body = {"market_id": market_id} if market_id else {}
        return self._request("POST", "/v1/orders/cancel-all", json_body=body)

    def estimate_fees(self, **params: Any) -> Any:
        """GET /v1/fees/estimate — pre-trade fee preview (``size``, ``price``, ...)."""
        return self._request("GET", "/v1/fees/estimate", params={k: str(v) for k, v in params.items()})

    def create_market(self, *, title: str, rules_text: str, resolution_rule: str,
                      primary_source_url: str, cutoff_time_ms: int, resolution_deadline_ms: int,
                      backup_source_urls: Optional[Sequence[str]] = None,
                      edge_cases_text: Optional[str] = None, description: Optional[str] = None,
                      idempotency_key: Optional[str] = None) -> Any:
        """POST /v1/composer/markets — create a market (sources must be https)."""
        body: Dict[str, Any] = {
            "title": title,
            "rules_text": rules_text,
            "resolution_rule": resolution_rule,
            "primary_source_url": primary_source_url,
            "cutoff_time_ms": int(cutoff_time_ms),
            "resolution_deadline_ms": int(resolution_deadline_ms),
        }
        if backup_source_urls:
            body["backup_source_urls"] = list(backup_source_urls)
        if edge_cases_text is not None:
            body["edge_cases_text"] = edge_cases_text
        if description is not None:
            body["description"] = description
        return self._request("POST", "/v1/composer/markets", json_body=body, idempotency_key=idempotency_key)

    # ── onboarding (no auth) ─────────────────────────────────────────────────
    def mint_sandbox_key(self, org_name: str, contact_handle: Optional[str] = None) -> Any:
        """POST /v1/sandbox-keys — anonymous sandbox key; ``api_key`` is shown once."""
        body: Dict[str, Any] = {"org_name": org_name}
        if contact_handle is not None:
            body["contact_handle"] = contact_handle
        return self._request("POST", "/v1/sandbox-keys", json_body=body)

    def apply(self, track: str, *, org: Optional[str] = None, email: Optional[str] = None,
              url: Optional[str] = None, description: Optional[str] = None) -> Any:
        """POST /v1/apply — apply for a builder track."""
        body: Dict[str, Any] = {"track": track}
        for k, v in (("org", org), ("email", email), ("url", url), ("description", description)):
            if v is not None:
                body[k] = v
        return self._request("POST", "/v1/apply", json_body=body)

    def get_application(self, application_code: str) -> Any:
        """GET /v1/apply/{ba_...} — application status."""
        return self._request("GET", f"/v1/apply/{_seg(application_code)}")

    # ── builder revenue ──────────────────────────────────────────────────────
    def settle_self(self, *, address: str, asset: str = "USDT", network: str = "polygon",
                    min_amount: float = 0) -> Any:
        """POST /v1/builders/me/settle — claim accrued builder fees."""
        return self._request("POST", "/v1/builders/me/settle",
                             json_body={"address": address, "asset": asset,
                                        "network": network, "min_amount": min_amount})

    # ── public audit log (no auth) ───────────────────────────────────────────
    def audit_status(self) -> Any:
        """GET /v1/audit/status."""
        return self._request("GET", "/v1/audit/status")

    def audit_latest_batch(self) -> Any:
        """GET /v1/audit/batches/latest."""
        return self._request("GET", "/v1/audit/batches/latest")

    def audit_batch(self, batch_num: int) -> Any:
        """GET /v1/audit/batches/{n}."""
        return self._request("GET", f"/v1/audit/batches/{_index(batch_num, 'batch_num', 0)}")

    def audit_event(self, seq: int) -> Any:
        """GET /v1/audit/events/{seq} — includes ``canonical`` for hash recomputation."""
        return self._request("GET", f"/v1/audit/events/{_index(seq, 'seq', 1)}")

    def audit_proof(self, seq: int) -> Any:
        """GET /v1/audit/proof/{seq} — Merkle proof plus ``expected_proof_length``."""
        return self._request("GET", f"/v1/audit/proof/{_index(seq, 'seq', 1)}")

    def audit_anchor(self, batch_num: int) -> Any:
        """GET /v1/audit/anchor/{n} — external anchor for a batch."""
        return self._request("GET", f"/v1/audit/anchor/{_index(batch_num, 'batch_num', 0)}")

    def verify_audit_event(self, seq: int, root: Union[str, Mapping[str, Any], None] = None) -> Dict[str, Any]:
        """Fetch event + proof for ``seq`` and run every offline check.

        See ``pax_api.audit.verify_event``. Pass ``root`` (the anchored root, or the anchored
        batch ``{"merkle_root", "first_seq", "last_seq"}``) for a check that does not rely on
        this API's own batch record.
        """
        event = self.audit_event(seq)["data"]
        proof = self.audit_proof(seq)["data"]
        return _audit.verify_event(event, proof, root=root)

    verify_merkle_proof = staticmethod(_audit.verify_merkle_proof)
    verify_event_hash = staticmethod(_audit.verify_event_hash)
    expected_proof_length = staticmethod(_audit.expected_proof_length)

    # ── generic ──────────────────────────────────────────────────────────────
    def request(self, method: str, path: str, params: Optional[Mapping[str, Any]] = None,
                json_body: Optional[Any] = None, idempotency_key: Optional[str] = None) -> Any:
        """Call any documented endpoint not wrapped yet (same auth, retries and envelope)."""
        if not str(path).startswith("/"):
            raise ValueError("path must start with '/' (e.g. '/v1/markets/movers')")
        return self._request(method, path, params=params, json_body=json_body, idempotency_key=idempotency_key)

    # ── webhooks (builder key) ───────────────────────────────────────────────
    def list_webhooks(self) -> Any:
        """GET /v1/webhooks."""
        return self._request("GET", "/v1/webhooks")

    def create_webhook(self, app_id: str, url: str, events: Sequence[str],
                       label: Optional[str] = None, description: Optional[str] = None) -> Any:
        """POST /v1/webhooks — ``data.signing_secret`` is shown once; store it."""
        body: Dict[str, Any] = {"app_id": app_id, "url": url, "events": list(events)}
        if label is not None:
            body["label"] = label
        if description is not None:
            body["description"] = description
        return self._request("POST", "/v1/webhooks", json_body=body)

    def get_webhook(self, webhook_id: str) -> Any:
        """GET /v1/webhooks/{id}."""
        return self._request("GET", f"/v1/webhooks/{_seg(webhook_id)}")

    def update_webhook(self, webhook_id: str, **fields: Any) -> Any:
        """PATCH /v1/webhooks/{id} — ``url``, ``events``, ``label``, ``description``, ``status``."""
        return self._request("PATCH", f"/v1/webhooks/{_seg(webhook_id)}",
                             json_body={k: v for k, v in fields.items() if v is not None})

    def delete_webhook(self, webhook_id: str) -> Any:
        """DELETE /v1/webhooks/{id}."""
        return self._request("DELETE", f"/v1/webhooks/{_seg(webhook_id)}")

    def rotate_webhook_secret(self, webhook_id: str) -> Any:
        """POST /v1/webhooks/{id}/rotate-secret — the old secret keeps signing for 24h."""
        return self._request("POST", f"/v1/webhooks/{_seg(webhook_id)}/rotate-secret", json_body={})

    def list_webhook_deliveries(self, webhook_id: str, **params: Any) -> Any:
        """GET /v1/webhooks/{id}/deliveries."""
        return self._request("GET", f"/v1/webhooks/{_seg(webhook_id)}/deliveries", params=params)

    def replay_webhook_delivery(self, webhook_id: str, delivery_id: str) -> Any:
        """POST /v1/webhooks/{id}/deliveries/{delivery_id}/replay."""
        return self._request("POST", f"/v1/webhooks/{_seg(webhook_id)}/deliveries/{_seg(delivery_id)}/replay",
                             json_body={})

    def test_webhook(self, webhook_id: str, event_type: Optional[str] = None,
                     data: Optional[Mapping[str, Any]] = None) -> Any:
        """POST /v1/webhooks/{id}/test — a signed sample (``is_test_event: true``)."""
        body: Dict[str, Any] = {}
        if event_type:
            body["event_type"] = event_type
        if data:
            body["data"] = dict(data)
        return self._request("POST", f"/v1/webhooks/{_seg(webhook_id)}/test", json_body=body)

    def list_webhook_events(self, **params: Any) -> Any:
        """GET /v1/webhook-events — your events as queued for delivery."""
        return self._request("GET", "/v1/webhook-events", params=params)

    # ── connect a user from a bot / CLI (device flow, builder key) ───────────
    def start_device_connect(self, client_id: str, scope: Union[str, Sequence[str], None] = None) -> Any:
        """POST /v1/connect/device — show ``data.verification_uri_complete`` to the user."""
        body: Dict[str, Any] = {"client_id": client_id}
        if scope:
            body["scope"] = scope if isinstance(scope, str) else " ".join(scope)
        return self._request("POST", "/v1/connect/device", json_body=body)

    def poll_device_connect(self, device_code: str) -> Any:
        """POST /v1/connect/device/token — ``{status: pending}`` or ``{status: connected, connection}``.

        Raises ACCESS_DENIED (403), DEVICE_REQUEST_EXPIRED (410) or DEVICE_CODE_INVALID (404)."""
        return self._request("POST", "/v1/connect/device/token", json_body={"device_code": device_code})

    def wait_for_connection(self, device: Union[str, Mapping[str, Any]], interval: Optional[float] = None,
                            timeout: Optional[float] = None, stop: Optional[threading.Event] = None) -> Dict[str, Any]:
        """Poll until the user approves; returns the connection (``account_ref``, ``scopes``, ...).

        ``device`` is the ``start_device_connect`` response (or its ``data``, or a device code).
        Raises the API error when the user declines or the request expires; 429 / 5xx / network
        errors are retried."""
        d = _data(device) if not isinstance(device, str) else {"device_code": device}
        code = d.get("device_code")
        if not code:
            raise ValueError("device_code missing")
        every = interval if interval is not None else max(5.0, float(d.get("interval") or 5))
        limit = timeout if timeout is not None else float(d.get("expires_in") or 600)

        def read() -> Tuple[Any, bool]:
            r = _data(self.poll_device_connect(code))
            return r, isinstance(r, dict) and r.get("status") == "connected"

        state = wait_loop("connect request", read, every, limit, stop=stop)
        return state.get("connection") if isinstance(state, dict) else state

    # ── public trader profiles (no key) ──────────────────────────────────────
    def get_trader(self, name: str) -> Any:
        """GET /v1/traders/{public name}."""
        return self._request("GET", f"/v1/traders/{_seg(name)}")

    def get_trader_trades(
        self,
        name: str,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        market_id: Optional[str] = None,
        side: Optional[str] = None,
        role: Optional[str] = None,
        since_ms: Optional[int] = None,
        until_ms: Optional[int] = None,
        min_notional: Optional[Union[str, float]] = None,
    ) -> Any:
        """GET /v1/traders/{public name}/trades — newest first, each with its ``role``.

        One page (``limit`` 1-500, default 100). ``data.next_cursor`` is set while older trades
        remain: pass it back as ``cursor`` (with the same filters) for the next page. Filters:
        ``market_id``, ``side`` (``"yes"`` / ``"no"``, the trader's side), ``role``
        (``"taker"`` / ``"maker"``), ``since_ms`` / ``until_ms`` (Unix ms, since inclusive,
        until exclusive), ``min_notional`` (USDT). :meth:`iter_trader_trades` walks every page.
        """
        return self._request("GET", f"/v1/traders/{_seg(name)}/trades", params={
            "limit": limit, "cursor": cursor, "market_id": market_id, "side": side, "role": role,
            "since_ms": since_ms, "until_ms": until_ms,
            "min_notional": None if min_notional is None else str(min_notional),
        })

    def iter_trader_trades(self, name: str, page_size: int = 500, **filters: Any) -> Iterator[Dict[str, Any]]:
        """Every trade of a trader, newest first, page by page (``get_trader_trades`` filters apply)."""
        cursor: Optional[str] = None
        while True:
            page = _data(self.get_trader_trades(name, limit=page_size, cursor=cursor, **filters)) or {}
            for row in page.get("trades") or []:
                yield row
            cursor = page.get("next_cursor")
            if not cursor:
                return

    def get_trader_positions(
        self, name: str, limit: Optional[int] = None, offset: Optional[int] = None, sort: Optional[str] = None,
    ) -> Any:
        """GET /v1/traders/{public name}/positions — the trader's positions, valued at the public price.

        ``data.summary`` totals every position; ``data.positions`` is one page (``limit`` 1-500,
        default 100, from ``offset``), sorted by ``sort``: ``"value"`` (default), ``"pnl"``,
        ``"shares"`` or ``"recent"``.
        """
        return self._request("GET", f"/v1/traders/{_seg(name)}/positions",
                             params={"limit": limit, "offset": offset, "sort": sort})

    # ── public daily data files (no key) ─────────────────────────────────────
    def data_exports(self) -> Dict[str, Any]:
        """GET /v1/data/exports — the manifest of daily files (path, rows, bytes, sha256)."""
        r = self._session.get(self.base_url + "/v1/data/exports", timeout=self.timeout,
                              headers={"Accept": "application/json"})
        if r.status_code != 200:
            raise PaxError("HTTP_%d" % r.status_code, "GET /v1/data/exports failed", r.status_code)
        return r.json()

    def download_export(self, kind: str, date: str) -> bytes:
        """One UTC day's file as gzip-compressed CSV bytes. ``kind`` is ``trades`` or ``markets``."""
        if kind not in ("trades", "markets"):
            raise ValueError("kind must be 'trades' or 'markets'")
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(date)):
            raise ValueError("date must be YYYY-MM-DD")
        path = f"/v1/data/exports/{kind}/{date}.csv.gz"
        r = self._session.get(self.base_url + path, timeout=self.timeout)
        if r.status_code != 200:
            raise PaxError("HTTP_%d" % r.status_code, "GET %s failed" % path, r.status_code)
        return r.content

    # ── builder fee ──────────────────────────────────────────────────────────
    def get_builder_fee(self, builder_id: Optional[str] = None) -> Any:
        """GET /v1/builders/me/fee, or a builder's public rate with ``builder_id``."""
        if builder_id:
            return self._request("GET", f"/v1/builders/{_seg(builder_id)}/fee")
        return self._request("GET", "/v1/builders/me/fee")

    def schedule_builder_fee(self, taker_bps: int, maker_bps: int) -> Any:
        """PUT /v1/builders/me/fee — schedules a rate change (takes effect after the notice period)."""
        return self._request("PUT", "/v1/builders/me/fee",
                             json_body={"taker_bps": int(taker_bps), "maker_bps": int(maker_bps)})

    def cancel_pending_builder_fee(self) -> Any:
        """DELETE /v1/builders/me/fee/pending."""
        return self._request("DELETE", "/v1/builders/me/fee/pending")

    def get_builder_fee_earnings(self, days: Optional[int] = None) -> Any:
        """GET /v1/builders/me/fee-earnings."""
        return self._request("GET", "/v1/builders/me/fee-earnings", params={"days": days})

    def get_builder_fee_ledger(self, from_ms: Optional[int] = None, to_ms: Optional[int] = None) -> Any:
        """GET /v1/builders/me/fee-ledger."""
        return self._request("GET", "/v1/builders/me/fee-ledger", params={"from_ms": from_ms, "to_ms": to_ms})

    def list_builder_fee_approvals(self) -> Any:
        """GET /v1/builder-fee-approvals — the builders you allow to charge you a fee."""
        return self._request("GET", "/v1/builder-fee-approvals")

    def approve_builder_fee(self, builder_id: str, max_taker_bps: int, max_maker_bps: int) -> Any:
        """POST /v1/builder-fee-approvals."""
        return self._request("POST", "/v1/builder-fee-approvals", json_body={
            "builder_id": builder_id, "max_taker_bps": int(max_taker_bps), "max_maker_bps": int(max_maker_bps)})

    def revoke_builder_fee_approval(self, builder_id: str) -> Any:
        """DELETE /v1/builder-fee-approvals/{builder_id}."""
        return self._request("DELETE", f"/v1/builder-fee-approvals/{_seg(builder_id)}")

    # ── price alerts ─────────────────────────────────────────────────────────
    def list_price_alerts(self, status: Optional[str] = None, market_id: Optional[str] = None,
                          limit: Optional[int] = None) -> Any:
        """GET /v1/price-alerts."""
        return self._request("GET", "/v1/price-alerts",
                             params={"status": status, "market_id": market_id, "limit": limit})

    def create_price_alert(self, market_id: str, condition: str, price: Any,
                           outcome: Optional[str] = None, label: Optional[str] = None) -> Any:
        """POST /v1/price-alerts — one-shot; fires ``price.alert.triggered`` the first time it holds."""
        body: Dict[str, Any] = {"market_id": market_id, "condition": condition, "price": str(price)}
        if outcome is not None:
            body["outcome"] = outcome
        if label is not None:
            body["label"] = label
        return self._request("POST", "/v1/price-alerts", json_body=body)

    def get_price_alert(self, alert_id: str) -> Any:
        """GET /v1/price-alerts/{id}."""
        return self._request("GET", f"/v1/price-alerts/{_seg(alert_id)}")

    def cancel_price_alert(self, alert_id: str) -> Any:
        """DELETE /v1/price-alerts/{id}."""
        return self._request("DELETE", f"/v1/price-alerts/{_seg(alert_id)}")

    # ── leaderboard (public) ─────────────────────────────────────────────────
    def get_leaderboard(self, **params: Any) -> Any:
        """GET /v1/leaderboard — ``window``, ``dimension``, ``category``, ``limit``, ``offset``."""
        return self._request("GET", "/v1/leaderboard", params=params)

    def get_largest_trades(self, window: Optional[str] = None, limit: Optional[int] = None) -> Any:
        """GET /v1/trades/largest."""
        return self._request("GET", "/v1/trades/largest", params={"window": window, "limit": limit})

    # ── builder account ──────────────────────────────────────────────────────
    def get_builder(self) -> Any:
        """GET /v1/builders/me."""
        return self._request("GET", "/v1/builders/me")

    def get_builder_tier_progress(self) -> Any:
        """GET /v1/builders/me/tier-progress."""
        return self._request("GET", "/v1/builders/me/tier-progress")

    def get_builder_leaderboard_rank(self) -> Any:
        """GET /v1/builders/me/leaderboard-rank."""
        return self._request("GET", "/v1/builders/me/leaderboard-rank")

    # webhook signature helpers (also importable from pax_api)
    verify_webhook_signature = staticmethod(_webhooks.verify_webhook_signature)
    construct_webhook_event = staticmethod(_webhooks.construct_webhook_event)

    # ── lifecycle ────────────────────────────────────────────────────────────
    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "PaxClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
