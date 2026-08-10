"""Unit tests for retry + backoff logic."""

import time
from unittest.mock import patch

import pytest

from pax_api.errors import PaxRateLimitError, PaxReadOnlyModeError, PaxServerError, PaxValidationError
from pax_api.retry import compute_backoff, run_with_retry


def test_backoff_within_bounds() -> None:
    for attempt in range(6):
        val = compute_backoff(attempt, base=1.0, cap=60.0, jitter=True)
        assert 0.0 <= val <= 60.0


def test_backoff_no_jitter_grows_exponentially() -> None:
    a = compute_backoff(0, base=1.0, cap=60.0, jitter=False)
    b = compute_backoff(3, base=1.0, cap=60.0, jitter=False)
    assert b > a


def test_retry_succeeds_after_transient_500() -> None:
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise PaxServerError(code="INTERNAL_ERROR", message="oops", http_status=500)
        return "ok"

    with patch("time.sleep"):
        result = run_with_retry(flaky, max_attempts=5)
    assert result == "ok"
    assert calls["n"] == 3


def test_no_retry_on_validation_400() -> None:
    calls = {"n": 0}

    def bad() -> None:
        calls["n"] += 1
        raise PaxValidationError(code="MISSING_FIELD", message="need id", http_status=400)

    with pytest.raises(PaxValidationError):
        run_with_retry(bad, max_attempts=5)
    assert calls["n"] == 1  # no retry


def test_no_retry_on_read_only_mode() -> None:
    calls = {"n": 0}

    def gated() -> None:
        calls["n"] += 1
        raise PaxReadOnlyModeError(code="READ_ONLY_MODE", message="paused", http_status=503)

    with pytest.raises(PaxReadOnlyModeError):
        run_with_retry(gated, max_attempts=5)
    assert calls["n"] == 1  # not retryable — ops decision


def test_rate_limit_respects_retry_after() -> None:
    calls = {"n": 0}
    sleeps = []

    def rl() -> str:
        calls["n"] += 1
        if calls["n"] < 2:
            raise PaxRateLimitError(code="RATE_LIMITED", message="slow", http_status=429, retry_after=7)
        return "ok"

    with patch("time.sleep", side_effect=lambda s: sleeps.append(s)):
        result = run_with_retry(rl, max_attempts=5)
    assert result == "ok"
    assert sleeps == [7]  # exact Retry-After respected


def test_max_attempts_gives_up() -> None:
    calls = {"n": 0}

    def always_fail() -> None:
        calls["n"] += 1
        raise PaxServerError(code="INTERNAL_ERROR", message="down", http_status=500)

    with patch("time.sleep"):
        with pytest.raises(PaxServerError):
            run_with_retry(always_fail, max_attempts=3)
    assert calls["n"] == 3
