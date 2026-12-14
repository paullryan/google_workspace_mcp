import pytest
from google.auth.exceptions import RefreshError

from auth.google_auth import GoogleAuthenticationError, get_authenticated_google_service
from auth.oauth_config import is_no_interactive_auth
from auth.service_decorator import _handle_token_refresh_error
from core.server import start_google_auth

EMAIL = "user@gmail.com"
AUTH_URL = "https://accounts.google.com/o/oauth2/auth?state=SECRET&code_challenge=X"


def _patch_auth(monkeypatch, credentials):
    async def fake_to_thread(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    async def fake_start_auth_flow(**kwargs):  # noqa: ARG001
        return AUTH_URL

    monkeypatch.setattr("auth.google_auth.get_fastmcp_session_id", lambda: None)
    monkeypatch.setattr("auth.google_auth.get_fastmcp_context", None)
    monkeypatch.setattr("auth.google_auth.asyncio.to_thread", fake_to_thread)
    monkeypatch.setattr("auth.google_auth.get_credentials", lambda **kw: credentials)
    monkeypatch.setattr(
        "auth.oauth_callback_server.get_transport_mode", lambda: "streamable-http"
    )
    monkeypatch.setattr(
        "auth.google_auth.get_oauth_redirect_uri",
        lambda: "http://localhost:8000/oauth2callback",
    )
    monkeypatch.setattr("auth.google_auth.start_auth_flow", fake_start_auth_flow)


async def _call():
    return await get_authenticated_google_service(
        service_name="gmail",
        version="v1",
        tool_name="test_tool",
        user_google_email=EMAIL,
        required_scopes=["scope.a"],
    )


@pytest.mark.parametrize("value", ["true", "1", "YES", " on "])
def test_flag_parsing_truthy(monkeypatch, value) -> None:
    monkeypatch.setenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", value)
    assert is_no_interactive_auth() is True


@pytest.mark.parametrize("value", [None, "", "false", "0", "nope"])
def test_flag_parsing_falsy(monkeypatch, value) -> None:
    if value is None:
        monkeypatch.delenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", raising=False)
    else:
        monkeypatch.setenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", value)
    assert is_no_interactive_auth() is False


@pytest.mark.asyncio
async def test_missing_account_returns_plain_error_without_url(monkeypatch):
    monkeypatch.setenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", "true")
    _patch_auth(monkeypatch, None)

    with pytest.raises(GoogleAuthenticationError) as exc:
        await _call()

    message = str(exc.value)
    assert "Account not connected" in message
    assert EMAIL in message
    assert "https://" not in message and "accounts.google.com" not in message


@pytest.mark.asyncio
async def test_default_behaviour_still_returns_auth_url(monkeypatch):
    monkeypatch.delenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", raising=False)
    _patch_auth(monkeypatch, None)

    with pytest.raises(GoogleAuthenticationError, match="accounts.google.com"):
        await _call()


@pytest.mark.asyncio
async def test_start_google_auth_refuses_when_flag_set(monkeypatch):
    monkeypatch.setenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", "true")
    monkeypatch.setattr("core.server.is_oauth21_enabled", lambda: False)

    async def fail(**kwargs):  # noqa: ARG001
        raise AssertionError("start_auth_flow must not run")

    monkeypatch.setattr("core.server.start_auth_flow", fail)

    result = await start_google_auth("Gmail", EMAIL)
    assert "Account not connected" in result
    assert "https://" not in result


def test_refresh_error_message_has_no_reauth_instructions(monkeypatch):
    monkeypatch.setenv("WORKSPACE_MCP_NO_INTERACTIVE_AUTH", "true")
    message = _handle_token_refresh_error(
        RefreshError("invalid_grant: Token has been expired or revoked."),
        EMAIL,
        "gmail",
    )
    assert "Account not connected" in message
    assert "start_google_auth" not in message
