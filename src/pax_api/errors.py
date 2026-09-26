"""Exception hierarchy for PAX SDK.

Every PAX error response returns a canonical envelope with an ``error.code``.
The client maps HTTP status + error.code to the most specific exception.
Catch ``PaxError`` for a blanket catch, or specific subclasses to react to
individual failures.
"""

from typing import Any, Dict, Optional


class PaxError(Exception):
    """Base class for all PAX SDK errors.

    Attributes:
        code: PAX error code (e.g. "MARKET_NOT_FOUND", "READ_ONLY_MODE").
        message: Human-readable message from the server.
        http_status: HTTP status code of the failed response.
        request_id: Server-assigned request ID — include this in support tickets.
        details: Optional structured details dict (per-endpoint schema).
        response_json: Raw response payload for debugging.
    """

    def __init__(
        self,
        code: str,
        message: str,
        http_status: int,
        request_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        response_json: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.code = code
        self.message = message
        self.http_status = http_status
        self.request_id = request_id
        self.details = details or {}
        self.response_json = response_json
        parts = [f"[{code}]", message]
        if request_id:
            parts.append(f"(request_id={request_id})")
        super().__init__(" ".join(parts))


# ── 4xx family ──────────────────────────────────────────────────────────────
class PaxAuthError(PaxError):
    """401 — MISSING_AUTH / INVALID_KEY / INVALID_SIGNATURE / SESSION_EXPIRED / KEY_REVOKED."""


class PaxWrongEnvKeyError(PaxAuthError):
    """401 WRONG_ENV_KEY — key's tier flag does not match the requested capability
    (e.g. a tier=self_serve key attempting an operation that requires a
    production tier like ``verified`` / ``trade_capped`` / ``trade_full``)."""


class PaxValidationError(PaxError):
    """400 — MISSING_FIELD / INVALID_TYPE / INVALID_ENUM / TEMPLATE_PARAMS_INVALID / INVALID_ORDER_SIZE."""


class PaxNotFoundError(PaxError):
    """404 — MARKET_NOT_FOUND / ORDER_NOT_FOUND / TEMPLATE_NOT_FOUND / SANDBOX_ONLY."""


class PaxSandboxOnlyError(PaxNotFoundError):
    """404 SANDBOX_ONLY — sandbox endpoint called on production."""


class PaxConflictError(PaxError):
    """409 — ORDER_ALREADY_FILLED / MARKET_CLOSED / DUPLICATE_CLIENT_ORDER_ID."""


class PaxRateLimitError(PaxError):
    """429 — RATE_LIMITED. Check ``retry_after`` for wait seconds."""

    def __init__(self, *args: Any, retry_after: Optional[int] = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.retry_after = retry_after


# ── 5xx family ──────────────────────────────────────────────────────────────
class PaxServerError(PaxError):
    """500/502/504 — INTERNAL_ERROR / UPSTREAM_ERROR / UPSTREAM_TIMEOUT."""


class PaxReadOnlyModeError(PaxError):
    """503 READ_ONLY_MODE — writes gated by ops team."""


class PaxCircuitBreakerError(PaxError):
    """503 CIRCUIT_BREAKER_OPEN — trading paused on this market/asset."""


# ── Mapping helper ──────────────────────────────────────────────────────────
_CODE_MAP = {
    "WRONG_ENV_KEY": PaxWrongEnvKeyError,
    "SANDBOX_ONLY": PaxSandboxOnlyError,
    "READ_ONLY_MODE": PaxReadOnlyModeError,
    "CIRCUIT_BREAKER_OPEN": PaxCircuitBreakerError,
}

_STATUS_MAP = {
    400: PaxValidationError,
    401: PaxAuthError,
    403: PaxAuthError,
    404: PaxNotFoundError,
    409: PaxConflictError,
    429: PaxRateLimitError,
    500: PaxServerError,
    502: PaxServerError,
    503: PaxServerError,
    504: PaxServerError,
}


def build_error(http_status: int, response_json: Dict[str, Any], retry_after: Optional[int] = None) -> PaxError:
    """Construct the most specific PaxError from an HTTP response."""
    raw_err = response_json.get("error")
    if isinstance(raw_err, dict):
        err = raw_err
        code = str(err.get("code") or "UNKNOWN")
        message = str(err.get("message") or code)
    else:
        # Legacy shape: {"ok": false, "error": "missing-api-key", "message": "..."}
        err = {}
        code = str(raw_err or "UNKNOWN")
        message = str(response_json.get("message") or code)

    meta = response_json.get("meta") if isinstance(response_json.get("meta"), dict) else {}
    request_id = meta.get("request_id") if isinstance(meta, dict) else None
    details = err.get("details") if isinstance(err.get("details"), dict) else None

    exc_class = _CODE_MAP.get(code) or _STATUS_MAP.get(http_status) or PaxError

    kwargs: Dict[str, Any] = {}
    if exc_class is PaxRateLimitError and retry_after is not None:
        kwargs["retry_after"] = retry_after

    return exc_class(
        code=code,
        message=message,
        http_status=http_status,
        request_id=request_id,
        details=details,
        response_json=response_json,
        **kwargs,
    )
