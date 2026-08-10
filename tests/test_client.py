"""Unit tests for PaxClient — uses `responses` to mock HTTP."""

import pytest
import responses

from pax_api import PaxClient, PaxWrongEnvKeyError, PaxSandboxOnlyError, PaxValidationError


SANDBOX_BASE = "https://sandbox.predictasiax.com/api"
PROD_BASE = "https://predictasiax.com/api"


@pytest.fixture
def sbx_client() -> PaxClient:
    return PaxClient(api_key="sk_test_dummy", env="sandbox", max_retries=1)


@responses.activate
def test_env_selection_sandbox(sbx_client: PaxClient) -> None:
    responses.add(responses.GET, f"{SANDBOX_BASE}/v1/health", json={"ok": True, "data": {}}, status=200)
    sbx_client.get_health()
    assert responses.calls[0].request.url.startswith(SANDBOX_BASE)


@responses.activate
def test_env_selection_prod() -> None:
    c = PaxClient(api_key="sk_live_dummy", env="production", max_retries=1)
    responses.add(responses.GET, f"{PROD_BASE}/v1/health", json={"ok": True, "data": {}}, status=200)
    c.get_health()
    assert responses.calls[0].request.url.startswith(PROD_BASE)


@responses.activate
def test_api_key_header_sent(sbx_client: PaxClient) -> None:
    responses.add(responses.GET, f"{SANDBOX_BASE}/v1/health", json={"ok": True}, status=200)
    sbx_client.get_health()
    assert responses.calls[0].request.headers.get("X-Api-Key") == "sk_test_dummy"


@responses.activate
def test_hmac_headers_sent_when_secret() -> None:
    c = PaxClient(api_key="sk_live_ABC", secret="s" * 64, passphrase="p", env="production", max_retries=1)
    responses.add(responses.GET, f"{PROD_BASE}/v1/health", json={"ok": True}, status=200)
    c.get_health()
    req = responses.calls[0].request
    assert req.headers.get("POLY_ACCESS_KEY") == "sk_live_ABC"
    assert req.headers.get("POLY_PASSPHRASE") == "p"
    assert req.headers.get("POLY_TIMESTAMP")
    assert req.headers.get("POLY_SIGNATURE")


@responses.activate
def test_wrong_env_key_raises(sbx_client: PaxClient) -> None:
    responses.add(
        responses.GET, f"{SANDBOX_BASE}/v1/health",
        json={"ok": False, "error": {"code": "WRONG_ENV_KEY", "message": "wrong env"},
              "meta": {"request_id": "req_abc"}},
        status=401,
    )
    with pytest.raises(PaxWrongEnvKeyError) as exc_info:
        sbx_client.get_health()
    assert exc_info.value.code == "WRONG_ENV_KEY"
    assert exc_info.value.request_id == "req_abc"


@responses.activate
def test_sandbox_only_on_prod_faucet_raises() -> None:
    c = PaxClient(api_key="sk_live_ABC", env="production", max_retries=1)
    responses.add(
        responses.POST, f"{PROD_BASE}/v1/sandbox/faucet",
        json={"ok": False, "error": {"code": "SANDBOX_ONLY", "message": "sandbox only"},
              "meta": {"request_id": "req_xyz"}},
        status=404,
    )
    with pytest.raises(PaxSandboxOnlyError):
        c.faucet()


@responses.activate
def test_validation_error_includes_details(sbx_client: PaxClient) -> None:
    responses.add(
        responses.POST, f"{SANDBOX_BASE}/v1/markets",
        json={"ok": False,
              "error": {"code": "TEMPLATE_PARAMS_INVALID",
                        "message": "Param asset not in allowed enum",
                        "details": {"field": "asset", "allowed": ["BTC", "ETH"], "got": "DOGE"}},
              "meta": {"request_id": "req_1"}},
        status=400,
    )
    with pytest.raises(PaxValidationError) as exc_info:
        sbx_client.create_market(template_id="crypto_price_binary_60s", params={"asset": "DOGE"})
    assert exc_info.value.details["allowed"] == ["BTC", "ETH"]
    assert exc_info.value.details["got"] == "DOGE"


def test_client_requires_credentials() -> None:
    with pytest.raises(ValueError, match="api_key or bearer_token"):
        PaxClient()


def test_secret_requires_passphrase() -> None:
    with pytest.raises(ValueError, match="passphrase"):
        PaxClient(api_key="k", secret="s" * 64)


@responses.activate
def test_context_manager(sbx_client: PaxClient) -> None:
    responses.add(responses.GET, f"{SANDBOX_BASE}/v1/health", json={"ok": True}, status=200)
    with PaxClient(api_key="sk_test_dummy", env="sandbox", max_retries=1) as c:
        c.get_health()
