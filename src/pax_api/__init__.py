"""PredictAsiaX (PAX) Python SDK.

Web3-native prediction market REST + WebSocket API client.
Homepage: https://predictasiax.com/developer
Docs: https://docs.predictasiax.com

Quick start:
    >>> from pax_api import PaxClient
    >>> client = PaxClient(api_key="sk_test_...", env="sandbox")
    >>> client.faucet()
    {'ok': True, 'data': {'balance_free': '10000.000000', ...}}

For HMAC signing (production trading bots):
    >>> client = PaxClient(
    ...     api_key="sk_live_...",
    ...     secret="<hex-secret>",
    ...     passphrase="<passphrase>",
    ... )
    >>> client.place_order(market_id="m_...", outcome_id="yes",
    ...                    side="buy", order_type="market", size="100")
"""

__version__ = "1.0.0"

from pax_api.client import PaxClient  # noqa: E402
from pax_api.ws_client import PaxWSClient  # noqa: E402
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
    "__version__",
]
