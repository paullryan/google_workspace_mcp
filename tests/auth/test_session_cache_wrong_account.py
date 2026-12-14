from types import SimpleNamespace

from auth.google_auth import get_credentials

ALICE = "alice@example.com"
BOB = "bob@example.com"
SESSION_ID = "session-1"


def _creds(name: str) -> SimpleNamespace:
    return SimpleNamespace(
        valid=True,
        expired=False,
        scopes=["scope.a"],
        refresh_token=f"refresh-{name}",
        id_token=None,
        name=name,
    )


class _SessionStore:
    def __init__(self, bound_email, credentials) -> None:
        self._bound_email = bound_email
        self._credentials = credentials

    def get_user_by_mcp_session(self, session_id: str):  # noqa: ARG002
        return self._bound_email

    def get_credentials_by_mcp_session(self, session_id: str):  # noqa: ARG002
        return self._credentials

    def store_session(self, **kwargs) -> None:  # noqa: ARG002
        pass


def _setup(monkeypatch, session_store, file_store_creds):
    requested = []

    def get_credential(email):
        requested.append(email)
        return file_store_creds.get(email)

    monkeypatch.delenv("MCP_SINGLE_USER_MODE", raising=False)
    monkeypatch.setattr(
        "auth.google_auth.get_oauth21_session_store", lambda: session_store
    )
    monkeypatch.setattr(
        "auth.google_auth.get_credential_store",
        lambda: SimpleNamespace(get_credential=get_credential),
    )
    monkeypatch.setattr("auth.google_auth.is_stateless_mode", lambda: False)
    return requested


def test_session_credential_for_other_account_is_not_served(monkeypatch) -> None:
    alice, bob = _creds("alice"), _creds("bob")
    requested = _setup(monkeypatch, _SessionStore(ALICE, alice), {BOB: bob})

    result = get_credentials(
        user_google_email=BOB, required_scopes=["scope.a"], session_id=SESSION_ID
    )

    assert result is bob
    assert requested == [BOB]


def test_other_account_session_without_stored_credential_returns_none(
    monkeypatch,
) -> None:
    _setup(monkeypatch, _SessionStore(ALICE, _creds("alice")), {})

    result = get_credentials(
        user_google_email=BOB, required_scopes=["scope.a"], session_id=SESSION_ID
    )

    assert result is None


def test_session_credential_for_same_account_is_still_used(monkeypatch) -> None:
    alice = _creds("alice")
    requested = _setup(monkeypatch, _SessionStore(ALICE, alice), {})

    result = get_credentials(
        user_google_email="Alice@Example.com",
        required_scopes=["scope.a"],
        session_id=SESSION_ID,
    )

    assert result is alice
    assert requested == []
