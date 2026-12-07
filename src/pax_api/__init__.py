"""PredictAsiaX (PAX) Python SDK.

Web3-native prediction market REST + WebSocket API client.
Homepage: https://predictasiax.com/developer
Docs: https://docs.predictasiax.com

Quick start:
    >>> from pax_api import PaxClient
    >>> PaxClient().audit_status()                      # public, no key
    >>> key = PaxClient().mint_sandbox_key(org_name="my-app")
    >>> pax = PaxClient(api_key=key["data"]["api_key"])  # Authorization: Bearer
    >>> pax.get_balance()

HMAC request signing (the key never leaves your machine):
    >>> pax = PaxClient(api_key="sk_live_...", key_id="api_...")
    >>> pax.place_order(market_id="...", side="yes", price="0.42", size="10")

Offline audit verification:
    >>> PaxClient().verify_audit_event(1866215)["ok"]
"""

__version__ = "3.4.0"

from pax_api.client import PaxClient  # noqa: E402
from pax_api.audit import (  # noqa: E402
    expected_proof_length,
    fields_match_canonical,
    verify_chain,
    verify_event,
    verify_event_hash,
    verify_merkle_proof,
)
from pax_api.ws_client import PaxWSClient  # noqa: E402
from pax_api.wait import (  # noqa: E402
    PaxWaitAbortedError,
    PaxWaitTimeoutError,
    is_transient_wait_error,
    normalize_order_status,
)
from pax_api.webhooks import (  # noqa: E402
    WEBHOOK_EVENT_TYPES,
    PaxWebhookSignatureError,
    construct_webhook_event,
    parse_webhook_signature_header,
    verify_webhook_signature,
)
from pax_api.errors import (  # noqa: E402
    PaxError,
    PaxAuthError,
    PaxRateLimitError,
    PaxValidationError,
    PaxNotFoundError,
    PaxConflictError,
    PaxServerError,
    PaxReadOnlyModeError,
    PaxSandboxOnlyError,
    PaxWrongEnvKeyError,
)

__all__ = [
    "PaxClient",
    "PaxWSClient",
    "PaxError",
    "PaxAuthError",
    "PaxRateLimitError",
    "PaxValidationError",
    "PaxNotFoundError",
    "PaxConflictError",
    "PaxServerError",
    "PaxReadOnlyModeError",
    "PaxSandboxOnlyError",
    "PaxWrongEnvKeyError",
    "PaxWaitTimeoutError",
    "PaxWaitAbortedError",
    "is_transient_wait_error",
    "normalize_order_status",
    "expected_proof_length",
    "verify_chain",
    "fields_match_canonical",
    "verify_event",
    "verify_event_hash",
    "verify_merkle_proof",
    "PaxWebhookSignatureError",
    "verify_webhook_signature",
    "construct_webhook_event",
    "parse_webhook_signature_header",
    "WEBHOOK_EVENT_TYPES",
    "__version__",
]
