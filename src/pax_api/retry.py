"""Retry logic with exponential backoff for transient failures.

Retry policy (matches docs.predictasiax.com/errors#retry-policy):
    - 4xx errors (except 429): DO NOT retry — fix the request.
    - 429: respect Retry-After header, otherwise exponential backoff.
    - 500/502/504: retry once immediately, then exponential backoff.
    - 503 READ_ONLY_MODE / CIRCUIT_BREAKER_OPEN: do not retry.
"""

from __future__ import annotations

import random
import time
from typing import Callable, Optional, Tuple, TypeVar

T = TypeVar("T")


def compute_backoff(attempt: int, base: float = 1.0, cap: float = 60.0, jitter: bool = True) -> float:
    """Full-jitter exponential backoff.

    ``sleep = random(0, min(cap, base * 2^attempt))``

    Args:
        attempt: 0-indexed retry attempt (0 = first retry).
        base: Base wait in seconds (default 1s).
        cap: Max wait in seconds (default 60s).
        jitter: If True, use full-jitter randomization.

    Returns:
        Seconds to sleep.
    """
    exp = min(cap, base * (2 ** attempt))
    return random.uniform(0, exp) if jitter else exp


def sleep_with_retry_after(retry_after_header: Optional[str], attempt: int, cap: float = 60.0) -> float:
    """Compute sleep duration for a 429 response.

    Respects Retry-After header (seconds) if present, else uses backoff.
    """
    if retry_after_header:
        try:
            return min(cap, float(retry_after_header))
        except (TypeError, ValueError):
            pass
    return compute_backoff(attempt, cap=cap)


def run_with_retry(
    fn: Callable[[], T],
    max_attempts: int = 5,
    retryable_statuses: Tuple[int, ...] = (429, 500, 502, 504),
    on_retry: Optional[Callable[[int, Exception], None]] = None,
) -> T:
    """Execute ``fn`` with retry on transient errors.

    Args:
        fn: Callable that returns T or raises PaxError. Should be idempotent
            (send ``client_order_id`` for order creates to guarantee this).
        max_attempts: Total attempts including the first (default 5).
        retryable_statuses: HTTP statuses that trigger retry.
        on_retry: Optional hook called before each retry with (attempt, exception).

    Returns:
        Result of successful ``fn`` invocation.

    Raises:
        The last exception if all attempts fail.
    """
    from pax_api.errors import PaxError, PaxRateLimitError, PaxReadOnlyModeError

    last_exc: Optional[Exception] = None
    for attempt in range(max_attempts):
        try:
            return fn()
        except PaxReadOnlyModeError:
            # Never retry — ops team decision, will not self-heal
            raise
        except PaxRateLimitError as e:
            last_exc = e
            if attempt >= max_attempts - 1:
                raise
            wait = e.retry_after if e.retry_after is not None else compute_backoff(attempt)
            if on_retry:
                on_retry(attempt + 1, e)
            time.sleep(wait)
        except PaxError as e:
            last_exc = e
            if e.http_status not in retryable_statuses or attempt >= max_attempts - 1:
                raise
            wait = compute_backoff(attempt)
            if on_retry:
                on_retry(attempt + 1, e)
            time.sleep(wait)
    assert last_exc is not None
    raise last_exc
