"""PredictAsiaX (PAX) Python SDK.

Web3-native prediction market REST + WebSocket API client.
Homepage: https://predictasiax.com/developer
Docs: https://docs.predictasiax.com

Quick start (anonymous sandbox mint in 30 sec):
    >>> from pax_api import PaxClient
    >>> boot = PaxClient(api_key="anonymous")
    >>> key = boot.mint_sandbox_key(org_name="my-app")
    >>> print(key["api_key"])   # sk_live_..., shown ONCE — save it
    >>> client = PaxClient(api_key=key["api_key"])
    >>> client.list_markets(category="crypto", limit=10)

For HMAC signing (production trading bots):
    >>> client = PaxClient(
    ...     api_key="sk_live_...",
    ...     secret="<hex-secret>",
    ...     passphrase="<passphrase>",
    ... )
    >>> client.place_order(market_id="m_...", outcome_id="yes",
    ...                    side="buy", order_type="market", size="100")

Environment model: sandbox is a *tier* on the key (tier=self_serve, $10/$100
caps), not a separate host. Same prefix, same URL — promote to production by
upgrading the key's tier.
"""

__version__ = "2.5.1"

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
