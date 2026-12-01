"""Waiting helpers behind ``PaxClient.wait_for_fill`` and ``PaxClient.wait_for_settlement``.

REST is the source of truth: a wait ends only on a state read back over REST. A WebSocket push
(when a connected :class:`~pax_api.ws_client.PaxWSClient` is passed) only wakes the poll loop
early, because pushes are best-effort and can be missed across a reconnect.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Optional, Tuple

import requests

from pax_api.errors import PaxError, PaxRateLimitError, PaxServerError

FINAL_ORDER_STATUSES = frozenset({"filled", "cancelled", "expired", "rejected"})


class PaxWaitTimeoutError(PaxError):
    """A wait reached its ``timeout``. ``last`` is the most recent state read (or ``None``)."""

    def __init__(self, what: str, timeout: float, last: Any) -> None:
        super().__init__("WAIT_TIMEOUT", "%s did not finish within %s s" % (what, timeout), 0)
        self.last = last


class PaxWaitAbortedError(PaxError):
    """The caller's ``stop`` event was set."""

    def __init__(self, what: str) -> None:
        super().__init__("WAIT_ABORTED", "%s: aborted" % what, 0)


def is_transient_wait_error(e: BaseException) -> bool:
    """True for a failure a wait rides out: 429, 5xx, or no HTTP answer (connection error,
    request timeout). An API error with any other status is not; it is raised."""
    if isinstance(e, (PaxRateLimitError, PaxServerError)):
        return True
    return isinstance(e, requests.RequestException)


def normalize_order_status(s: Any) -> str:
    """One lower-case spelling per state ("PARTIAL" -> "partially_filled", "canceled" -> "cancelled")."""
    k = str(s if s is not None else "").strip().lower()
    if k.startswith("order_status_"):
        k = k[len("order_status_"):]
    if k in ("partial", "partially_filled"):
        return "partially_filled"
    if k == "canceled":
        return "cancelled"
    return k


def wait_loop(
    what: str,
    read: Callable[[], Tuple[Any, bool]],
    interval: float,
    timeout: Optional[float],
    stop: Optional[threading.Event] = None,
    subscribe: Optional[Callable[[Callable[[], None]], Callable[[], None]]] = None,
) -> Any:
    """Call ``read`` (returns ``(state, done)``) until done, ``timeout`` seconds pass (``None`` or
    0 = no limit) or ``stop`` is set. ``subscribe(wake)`` may register an early wake-up and
    return an unregister function. Transient errors from ``read`` count as "not done yet"."""
    started = time.monotonic()
    wake = threading.Event()
    unsubscribe = subscribe(wake.set) if subscribe else (lambda: None)
    last: Any = None
    try:
        while True:
            if stop is not None and stop.is_set():
                raise PaxWaitAbortedError(what)
            wake.clear()
            try:
                state, done = read()
            except Exception as e:  # noqa: BLE001
                if not is_transient_wait_error(e):
                    raise
                state, done = None, False
            if state is not None:
                last = state
            if done:
                return state
            if timeout:
                left = timeout - (time.monotonic() - started)
                if left <= 0:
                    raise PaxWaitTimeoutError(what, timeout, last)
            else:
                left = float("inf")
            # Sleep until the next poll, an early wake (WS push) or stop, checking stop often.
            deadline = time.monotonic() + min(interval, left)
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0 or wake.is_set():
                    break
                if stop is not None and stop.is_set():
                    raise PaxWaitAbortedError(what)
                wake.wait(min(rem, 0.1))
    finally:
        unsubscribe()
