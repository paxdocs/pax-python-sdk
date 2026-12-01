"""WebSocket client for the PAX real-time API.

Wraps ``websocket-client`` with:
    - Auto-reconnect + exponential backoff
    - SUBSCRIBE / UNSUBSCRIBE / AUTH / LOCALE helpers
    - Per-type event dispatch via callbacks
    - Heartbeat handled by underlying lib

Private events need a sign-in token. The API key is never sent on the socket: the
client mints a single-use token over HTTPS (``POST /v1/ws/token``) before every
connect and reconnect. With an HMAC key or OAuth token pass
``token_provider=lambda: client.create_ws_token()["data"]["token"]``.

Example:
    >>> ws = PaxWSClient(api_key="sk_live_...")
    >>> ws.on("user_orders_update", lambda evt: print("order:", evt))
    >>> ws.on("fast_tick", lambda evt: print("tick:", evt))
    >>> ws.subscribe(["fast_tick", "trade_executed"])
    >>> ws.run_forever()
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

try:
    import websocket
except ImportError as e:
    raise ImportError(
        "PaxWSClient requires the 'websocket-client' package. Install with: pip install pax-api[ws] "
        "or pip install websocket-client"
    ) from e

# Same WSS endpoint for every env — sandbox is a tier on the key, not a host.
_ENV_URLS = {
    "production": "wss://predictasiax.com/ws",
    "prod":       "wss://predictasiax.com/ws",
    "live":       "wss://predictasiax.com/ws",
    "sandbox":    "wss://predictasiax.com/ws",
    "test":       "wss://predictasiax.com/ws",
}

_log = logging.getLogger("pax_api.ws")



def _require_secure_ws(url: str) -> str:
    """Only ``wss://`` is accepted; ``ws://`` is allowed for a loopback host only.

    The AUTH frame carries the credential, so a plaintext socket would expose it.
    """
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("WebSocket url may not carry credentials; got a URL with user info")
    host = (parts.hostname or "").lower()
    if parts.scheme == "wss" and parts.netloc:
        return url
    if parts.scheme == "ws" and (host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")):
        return url
    raise ValueError("WebSocket url must use wss:// (ws:// is accepted only for localhost); got %r" % url)


_AUTH_FAILURE_TYPES = frozenset(("auth_denied", "force_logout"))


class PaxWSClient:
    """PAX WebSocket client with auto-reconnect + typed event dispatch.

    Args:
        api_key: Optional API key. Used over HTTPS only, to mint a single-use
            sign-in token for each connect; never sent on the socket.
        token_provider: Optional callable returning a fresh sign-in token
            (``POST /v1/ws/token``). Called on every connect and reconnect;
            takes precedence over ``api_key``.
        api_base_url: REST base for minting tokens from ``api_key``.
        env: "production" (default) or "sandbox". Overridden by ``url``.
        url: Full ``wss://...`` URL (overrides env).
        locale: BCP-47 tag for i18n rendering (e.g. "zh-CN"). Auto-sent post-connect.
        reconnect: Auto-reconnect on close/error.
        backoff_min: Initial reconnect wait (seconds).
        backoff_max: Max reconnect wait (seconds).
        subscribe_on_connect: List of channels to auto-subscribe on connect + reconnect.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        env: str = "production",
        url: Optional[str] = None,
        locale: Optional[str] = None,
        reconnect: bool = True,
        backoff_min: float = 1.0,
        backoff_max: float = 60.0,
        subscribe_on_connect: Optional[List[str]] = None,
        token_provider: Optional[Callable[[], str]] = None,
        api_base_url: str = "https://api.predictasiax.com",
    ) -> None:
        from pax_api.client import _normalize_base_url  # client does not import ws_client

        self.api_key = api_key
        # The API key is sent here to mint sign-in tokens: same rule as PaxClient(base_url=...)
        # (https://, cleartext only for loopback, no credentials in the URL). Checked up front
        # so a bad value fails at construction rather than on the first reconnect.
        self.api_base_url = _normalize_base_url(api_base_url)
        self._token_provider = token_provider or (self._mint_with_api_key if api_key else None)
        self.locale = locale
        self.url = _require_secure_ws(url or _ENV_URLS.get(env.lower()) or _ENV_URLS["production"])
        self.reconnect = reconnect
        self.backoff_min = backoff_min
        self.backoff_max = backoff_max
        self._subscribe_on_connect: List[str] = list(subscribe_on_connect or [])
        self._handlers: Dict[str, List[Callable[[Dict[str, Any]], None]]] = {}
        self._catch_all: List[Callable[[Dict[str, Any]], None]] = []
        self._error_handlers: List[Callable[[Exception], None]] = []
        self._ws: Optional["websocket.WebSocketApp"] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._backoff_current = backoff_min

    # ── event handlers ──────────────────────────────────────────────────────
    def on(self, event_type: str, handler: Callable[[Dict[str, Any]], None]) -> None:
        """Register a handler for a specific event type (e.g. "fast_tick")."""
        self._handlers.setdefault(event_type, []).append(handler)

    def off(self, event_type: str, handler: Callable[[Dict[str, Any]], None]) -> None:
        """Remove a handler registered with :meth:`on` (no-op if it is not registered)."""
        lst = self._handlers.get(event_type)
        if lst and handler in lst:
            self._handlers[event_type] = [h for h in lst if h is not handler]

    def on_any(self, handler: Callable[[Dict[str, Any]], None]) -> None:
        """Register a catch-all handler for every incoming event."""
        self._catch_all.append(handler)

    def on_error(self, handler: Callable[[Exception], None]) -> None:
        """Register a handler for socket errors and refused or revoked sign-ins.

        A refused sign-in (``auth_denied``) or a revoked one (``force_logout``) arrives as a
        :class:`~pax_api.errors.PaxError` with code ``WS_AUTH_DENIED`` / ``WS_FORCE_LOGOUT``;
        without this, private channels would just go quiet while the socket stays open.
        """
        self._error_handlers.append(handler)

    def _emit_error(self, err: Exception) -> None:
        for h in self._error_handlers:
            try:
                h(err)
            except Exception as e:  # noqa: BLE001
                _log.exception("error handler raised: %s", e)

    # ── client → server commands ────────────────────────────────────────────
    def subscribe(self, channels: Iterable[str]) -> None:
        """Batch subscribe (10 msgs/sec client throttle — batch when possible)."""
        self._send({"method": "SUBSCRIBE", "params": list(channels)})

    def unsubscribe(self, channels: Iterable[str]) -> None:
        self._send({"method": "UNSUBSCRIBE", "params": list(channels)})

    def auth(self, token: Optional[str] = None) -> None:
        """Send AUTH. Uses ``token`` if given, else a fresh one from token_provider / api_key."""
        tok = token or (self._token_provider() if self._token_provider else None)
        if not tok:
            raise ValueError("No auth token provided (pass token, token_provider or api_key)")
        self._send({"method": "AUTH", "token": tok})

    def _mint_with_api_key(self) -> str:
        from pax_api.client import PaxClient  # local import: client does not import ws_client

        resp = PaxClient(api_key=self.api_key, base_url=self.api_base_url).create_ws_token()
        tok = ((resp or {}).get("data") or {}).get("token") if isinstance(resp, dict) else None
        if not tok:
            raise RuntimeError("ws token mint returned no token")
        return tok

    def set_locale(self, locale: str) -> None:
        self.locale = locale
        self._send({"method": "LOCALE", "locale": locale})

    # ── lifecycle ───────────────────────────────────────────────────────────
    def run_forever(self, ping_interval: float = 25.0, ping_timeout: float = 10.0) -> None:
        """Blocking event loop with auto-reconnect. Call ``close()`` to stop."""
        self._stop.clear()
        while not self._stop.is_set():
            try:
                self._connect_and_run(ping_interval=ping_interval, ping_timeout=ping_timeout)
            except Exception as e:
                _log.warning("WS loop error: %s", e)
            if not self.reconnect or self._stop.is_set():
                break
            wait = min(self.backoff_max, self._backoff_current)
            _log.info("Reconnecting in %.1fs", wait)
            time.sleep(wait)
            self._backoff_current = min(self.backoff_max, self._backoff_current * 2)

    def start(self, ping_interval: float = 25.0, ping_timeout: float = 10.0) -> None:
        """Start the WS in a background thread."""
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self.run_forever,
            kwargs={"ping_interval": ping_interval, "ping_timeout": ping_timeout},
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        """Stop reconnecting and close the connection."""
        self._stop.set()
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:  # noqa: BLE001
                pass

    # ── internals ───────────────────────────────────────────────────────────
    def _connect_and_run(self, ping_interval: float, ping_timeout: float) -> None:
        def on_open(ws: "websocket.WebSocketApp") -> None:
            self._backoff_current = self.backoff_min
            _log.info("WS connected: %s", self.url)
            if self._token_provider:
                try:
                    tok = self._token_provider()
                except Exception as e:  # noqa: BLE001
                    _log.warning("WS sign-in token unavailable: %s", e)
                    tok = None
                if tok:
                    self._send({"method": "AUTH", "token": tok})
            if self.locale:
                self._send({"method": "LOCALE", "locale": self.locale})
            if self._subscribe_on_connect:
                self._send({"method": "SUBSCRIBE", "params": self._subscribe_on_connect})

        def on_message(ws: "websocket.WebSocketApp", raw: str) -> None:
            try:
                evt = json.loads(raw)
            except json.JSONDecodeError:
                _log.warning("WS non-JSON message: %s", raw[:120])
                return
            evt_type = evt.get("type") if isinstance(evt, dict) else None
            for cb in self._catch_all:
                try:
                    cb(evt)
                except Exception as e:  # noqa: BLE001
                    _log.exception("catch-all handler raised: %s", e)
            if evt_type in _AUTH_FAILURE_TYPES:
                from pax_api.errors import PaxError

                code = evt.get("code") if isinstance(evt.get("code"), str) else evt_type
                revoked = evt_type == "force_logout"
                self._emit_error(PaxError(
                    "WS_FORCE_LOGOUT" if revoked else "WS_AUTH_DENIED",
                    "WebSocket sign-in %s: %s" % ("revoked" if revoked else "refused", code),
                    0,
                    response_json=evt,
                ))
            if isinstance(evt_type, str):
                for cb in list(self._handlers.get(evt_type, ())):
                    try:
                        cb(evt)
                    except Exception as e:  # noqa: BLE001
                        _log.exception("handler for %s raised: %s", evt_type, e)

        def on_error(ws: "websocket.WebSocketApp", err: Any) -> None:
            _log.warning("WS error: %s", err)
            self._emit_error(err if isinstance(err, Exception) else RuntimeError(str(err)))

        def on_close(ws: "websocket.WebSocketApp", code: Any, reason: Any) -> None:
            _log.info("WS closed code=%s reason=%s", code, reason)

        self._ws = websocket.WebSocketApp(
            self.url, on_open=on_open, on_message=on_message,
            on_error=on_error, on_close=on_close,
        )
        # Blocks until closed
        self._ws.run_forever(ping_interval=ping_interval, ping_timeout=ping_timeout)

    def _send(self, obj: Dict[str, Any]) -> None:
        if not self._ws or not getattr(self._ws, "sock", None):
            raise RuntimeError("WS not connected yet — call after on_open or via subscribe_on_connect")
        self._ws.send(json.dumps(obj, separators=(",", ":")))
