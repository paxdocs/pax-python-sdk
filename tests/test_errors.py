"""Unit tests for error mapping."""

import pytest

from pax_api.errors import (
    PaxAuthError,
    PaxError,
    PaxNotFoundError,
    PaxRateLimitError,
    PaxReadOnlyModeError,
    PaxSandboxOnlyError,
    PaxValidationError,
    PaxWrongEnvKeyError,
    build_error,
)


def test_wrong_env_key_specific_class() -> None:
    payload = {"ok": False, "error": {"code": "WRONG_ENV_KEY", "message": "wrong env"},
               "meta": {"request_id": "req_abc"}}
    exc = build_error(401, payload)
    assert isinstance(exc, PaxWrongEnvKeyError)
    assert isinstance(exc, PaxAuthError)  # inheritance
    assert exc.code == "WRONG_ENV_KEY"
    assert exc.request_id == "req_abc"
    assert exc.http_status == 401


def test_sandbox_only_specific_class() -> None:
    payload = {"ok": False, "error": {"code": "SANDBOX_ONLY", "message": "sandbox only"},
               "meta": {"request_id": "req_xyz"}}
    exc = build_error(404, payload)
    assert isinstance(exc, PaxSandboxOnlyError)
    assert isinstance(exc, PaxNotFoundError)


def test_read_only_mode_specific_class() -> None:
    payload = {"ok": False, "error": {"code": "READ_ONLY_MODE", "message": "paused"}, "meta": {}}
    exc = build_error(503, payload)
    assert isinstance(exc, PaxReadOnlyModeError)


def test_validation_error_by_status() -> None:
    payload = {"ok": False, "error": {"code": "MISSING_FIELD", "message": "template_id required",
                                       "details": {"field": "template_id"}}}
    exc = build_error(400, payload)
    assert isinstance(exc, PaxValidationError)
    assert exc.details == {"field": "template_id"}


def test_rate_limit_carries_retry_after() -> None:
    payload = {"ok": False, "error": {"code": "RATE_LIMITED", "message": "slow down"}}
    exc = build_error(429, payload, retry_after=13)
    assert isinstance(exc, PaxRateLimitError)
    assert exc.retry_after == 13


def test_legacy_string_error_shape() -> None:
    # Legacy shape: error is a string, not object
    payload = {"ok": False, "error": "missing-api-key", "meta": {"request_id": "req_1"}}
    exc = build_error(401, payload)
    assert isinstance(exc, PaxAuthError)
    assert exc.code == "missing-api-key"


def test_str_representation() -> None:
    exc = PaxError(code="MARKET_NOT_FOUND", message="Market m_abc not found",
                   http_status=404, request_id="req_123")
    s = str(exc)
    assert "MARKET_NOT_FOUND" in s
    assert "Market m_abc not found" in s
    assert "req_123" in s
