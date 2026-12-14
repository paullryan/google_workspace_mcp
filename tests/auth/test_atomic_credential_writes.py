import json
import os
import stat
import threading
from datetime import datetime

from google.oauth2.credentials import Credentials

from auth import credential_store as cs
from auth.credential_store import (
    LocalDirectoryCredentialStore,
    atomic_write_bytes,
    get_refresh_lock,
)

EMAIL = "user@example.com"


def _creds(token: str = "tok") -> Credentials:
    return Credentials(
        token=token,
        refresh_token="refresh",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="secret",
        scopes=["scope.a"],
        expiry=datetime(2030, 1, 1),
    )


def test_store_credential_writes_0600_and_round_trips(tmp_path) -> None:
    store = LocalDirectoryCredentialStore(str(tmp_path))
    assert store.store_credential(EMAIL, _creds("one"))

    path = tmp_path / "user@example.com.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert store.get_credential(EMAIL).token == "one"
    assert store.list_users() == [EMAIL]


def test_store_credential_leaves_no_temp_files(tmp_path) -> None:
    store = LocalDirectoryCredentialStore(str(tmp_path))
    store.store_credential(EMAIL, _creds("one"))
    store.store_credential(EMAIL, _creds("two"))

    assert sorted(os.listdir(tmp_path)) == ["user@example.com.json"]
    assert store.get_credential(EMAIL).token == "two"


def test_failed_write_keeps_previous_file_intact(tmp_path, monkeypatch) -> None:
    store = LocalDirectoryCredentialStore(str(tmp_path))
    store.store_credential(EMAIL, _creds("good"))

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(cs.os, "replace", boom)
    assert store.store_credential(EMAIL, _creds("bad")) is False

    monkeypatch.undo()
    assert store.get_credential(EMAIL).token == "good"
    assert sorted(os.listdir(tmp_path)) == ["user@example.com.json"]


def test_replace_is_used_so_readers_never_see_a_partial_file(
    tmp_path, monkeypatch
) -> None:
    target = tmp_path / "x.json"
    target.write_text(json.dumps({"v": 1}))
    seen = {}
    real_replace = os.replace

    def spy(src, dst):
        seen["tmp_content"] = open(src, "rb").read()
        seen["target_before"] = open(dst, "rb").read()
        real_replace(src, dst)

    monkeypatch.setattr(cs.os, "replace", spy)
    atomic_write_bytes(str(target), b'{"v": 2}')

    assert seen["target_before"] == b'{"v": 1}'
    assert seen["tmp_content"] == b'{"v": 2}'
    assert json.loads(target.read_text()) == {"v": 2}
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_refresh_lock_is_per_email_and_case_insensitive() -> None:
    assert get_refresh_lock("A@x.com") is get_refresh_lock("a@x.com")
    assert get_refresh_lock("a@x.com") is not get_refresh_lock("b@x.com")


def test_concurrent_refresh_happens_once(tmp_path, monkeypatch) -> None:
    from auth import google_auth

    store = LocalDirectoryCredentialStore(str(tmp_path))
    expired = Credentials(
        token="old",
        refresh_token="refresh",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="secret",
        scopes=["scope.a"],
        expiry=datetime(2000, 1, 1),
    )
    store.store_credential(EMAIL, expired)

    refresh_calls = []

    def fake_refresh(self, request):
        refresh_calls.append(1)
        self.token = "new"
        self.expiry = datetime(2999, 1, 1)

    monkeypatch.setattr(Credentials, "refresh", fake_refresh)
    monkeypatch.setenv("MCP_SINGLE_USER_MODE", "1")
    monkeypatch.setattr(google_auth, "get_credential_store", lambda: store)
    monkeypatch.setattr(google_auth, "is_stateless_mode", lambda: False)

    results = []

    def worker() -> None:
        results.append(
            google_auth.get_credentials(
                user_google_email=EMAIL, required_scopes=["scope.a"], session_id=None
            )
        )

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(refresh_calls) == 1
    assert all(r is not None and r.token == "new" for r in results)
    assert store.get_credential(EMAIL).token == "new"
