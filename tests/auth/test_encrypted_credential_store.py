import json
import logging
import os
import stat
from datetime import datetime

import pytest
from google.oauth2.credentials import Credentials

from auth import credential_store as cs
from auth.credential_store import (
    EncryptedDirectoryCredentialStore,
    LocalDirectoryCredentialStore,
)

EMAIL = "user@example.com"
TOKEN = "ya29.super-secret-access-token"
REFRESH = "1//super-secret-refresh-token"


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(os.urandom(32))
    path.chmod(0o600)
    return str(path)


def _creds() -> Credentials:
    return Credentials(
        token=TOKEN,
        refresh_token=REFRESH,
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="client-secret-value",
        scopes=["scope.a"],
        expiry=datetime(2030, 1, 1),
    )


def _store(tmp_path, key_file):
    d = tmp_path / "creds"
    return EncryptedDirectoryCredentialStore(str(d), key_file=key_file), d


def test_round_trip_and_ciphertext_on_disk(tmp_path, key_file) -> None:
    store, d = _store(tmp_path, key_file)
    assert store.store_credential(EMAIL, _creds())

    path = d / "user@example.com.json"
    raw = path.read_bytes()
    assert raw.startswith(EncryptedDirectoryCredentialStore.MAGIC)
    for secret in (TOKEN, REFRESH, "client-secret-value"):
        assert secret.encode() not in raw
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    loaded = store.get_credential(EMAIL)
    assert loaded.token == TOKEN
    assert loaded.refresh_token == REFRESH
    assert loaded.scopes == ["scope.a"]
    assert store.list_users() == [EMAIL]


def test_plaintext_file_is_refused(tmp_path, key_file) -> None:
    store, d = _store(tmp_path, key_file)
    d.mkdir()
    (d / "user@example.com.json").write_text(
        json.dumps({"token": TOKEN, "refresh_token": REFRESH})
    )
    assert store.get_credential(EMAIL) is None


def test_wrong_key_and_tampering_fail(tmp_path, key_file) -> None:
    store, d = _store(tmp_path, key_file)
    store.store_credential(EMAIL, _creds())

    other_key = tmp_path / "other"
    other_key.write_bytes(os.urandom(32))
    other = EncryptedDirectoryCredentialStore(str(d), key_file=str(other_key))
    assert other.get_credential(EMAIL) is None

    path = d / "user@example.com.json"
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 0x01
    path.write_bytes(bytes(raw))
    assert store.get_credential(EMAIL) is None


def test_file_copied_to_another_account_fails(tmp_path, key_file) -> None:
    store, d = _store(tmp_path, key_file)
    store.store_credential(EMAIL, _creds())
    (d / "other@example.com.json").write_bytes(
        (d / "user@example.com.json").read_bytes()
    )
    assert store.get_credential("other@example.com") is None
    assert store.get_credential(EMAIL) is not None


def test_nonce_is_fresh_per_write(tmp_path, key_file) -> None:
    store, d = _store(tmp_path, key_file)
    store.store_credential(EMAIL, _creds())
    first = (d / "user@example.com.json").read_bytes()
    store.store_credential(EMAIL, _creds())
    assert (d / "user@example.com.json").read_bytes() != first


def test_key_file_validation(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("WORKSPACE_MCP_CREDENTIAL_KEY_FILE", raising=False)
    with pytest.raises(ValueError, match="KEY_FILE"):
        EncryptedDirectoryCredentialStore(str(tmp_path))

    short = tmp_path / "short"
    short.write_bytes(b"x" * 16)
    with pytest.raises(ValueError, match="32 bytes") as exc:
        EncryptedDirectoryCredentialStore(str(tmp_path), key_file=str(short))
    assert "xxxx" not in str(exc.value)

    with pytest.raises(ValueError, match="Cannot read"):
        EncryptedDirectoryCredentialStore(
            str(tmp_path), key_file=str(tmp_path / "missing")
        )


def test_no_key_or_token_material_in_logs(tmp_path, key_file, caplog) -> None:
    key = open(key_file, "rb").read()
    with caplog.at_level(logging.DEBUG):
        store, d = _store(tmp_path, key_file)
        store.store_credential(EMAIL, _creds())
        store.get_credential(EMAIL)
        (d / "user@example.com.json").write_bytes(b"{}")
        store.get_credential(EMAIL)
    text = caplog.text
    assert TOKEN not in text and REFRESH not in text
    assert key.hex() not in text and repr(key) not in text


def test_factory_selects_encrypted_backend(tmp_path, key_file, monkeypatch) -> None:
    monkeypatch.setenv("WORKSPACE_MCP_CREDENTIAL_STORE_BACKEND", "encrypted_directory")
    monkeypatch.setenv("WORKSPACE_MCP_CREDENTIAL_KEY_FILE", key_file)
    monkeypatch.setenv("WORKSPACE_MCP_CREDENTIALS_DIR", str(tmp_path / "c"))
    monkeypatch.setattr(cs, "_credential_store", None)
    try:
        assert isinstance(cs.get_credential_store(), EncryptedDirectoryCredentialStore)
    finally:
        cs._credential_store = None


def test_default_backend_still_plaintext(tmp_path) -> None:
    store = LocalDirectoryCredentialStore(str(tmp_path))
    store.store_credential(EMAIL, _creds())
    assert (
        json.loads((tmp_path / "user@example.com.json").read_text())["token"] == TOKEN
    )
