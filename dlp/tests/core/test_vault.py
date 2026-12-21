import sqlite3

import pytest

from tranquera_dlp.tokens import TOKEN_RE
from tranquera_dlp.types import DataType
from tranquera_dlp.vault import Vault, VaultUnavailable


def test_same_value_same_token_across_formats(vault):
    a = vault.tokenize("alice", DataType.CARD, "4111 1111 1111 1111")
    b = vault.tokenize("alice", DataType.CARD, "4111-1111-1111-1111")
    assert a == b
    assert TOKEN_RE.fullmatch(a)
    assert a.startswith("[[CARD_")


def test_email_normalized_case(vault):
    assert vault.tokenize("alice", DataType.EMAIL, "Ana@Example.com") == vault.tokenize(
        "alice", DataType.EMAIL, "ana@example.com"
    )


def test_resolve_returns_first_seen_value(vault):
    token = vault.tokenize("alice", DataType.PHONE, "+54 11 5555-0101")
    entry = vault.resolve("alice", token)
    assert entry is not None
    assert entry.value == "+54 11 5555-0101"
    assert entry.type is DataType.PHONE


def test_other_users_token_is_not_resolved(vault):
    token = vault.tokenize("alice", DataType.EMAIL, "ana@example.com")
    assert vault.resolve("bob", token) is None
    assert vault.known("bob") == []


def test_tokens_differ_between_users(vault):
    a = vault.tokenize("alice", DataType.EMAIL, "ana@example.com")
    b = vault.tokenize("bob", DataType.EMAIL, "ana@example.com")
    assert a != b


def test_expired_entries_are_not_resolved(vault, clock):
    token = vault.tokenize("alice", DataType.EMAIL, "ana@example.com")
    clock.now += 3601
    assert vault.resolve("alice", token) is None
    assert vault.known("alice") == []


def test_tokenize_refreshes_expiry(vault, clock):
    token = vault.tokenize("alice", DataType.EMAIL, "ana@example.com")
    clock.now += 3000
    vault.tokenize("alice", DataType.EMAIL, "ana@example.com")
    clock.now += 3000
    assert vault.resolve("alice", token) is not None


def test_unknown_or_malformed_token(vault):
    assert vault.resolve("alice", "[[EMAIL_ffff]]") is None
    assert vault.resolve("alice", "not a token") is None


def test_values_are_encrypted_at_rest(tmp_path, clock):
    path = tmp_path / "v.sqlite"
    vault = Vault(path, b"k" * 32, clock=clock)
    vault.tokenize("alice", DataType.SECRET, "sk-live-canary-ZZTOP-0001")
    vault.close()
    raw = path.read_bytes()
    assert b"sk-live-canary-ZZTOP-0001" not in raw
    assert b"alice" not in raw


def test_suffix_lengthens_on_collision(vault, monkeypatch):
    import tranquera_dlp.vault as module

    real = module.hmac.new

    class Fixed:
        def __init__(self, digest: str) -> None:
            self._digest = digest

        def hexdigest(self) -> str:
            return self._digest

    calls = iter(["abcd1111", "abcd2222"])

    def fake(key, msg, mod):
        if msg.startswith(b"EMAIL|"):
            return Fixed(next(calls))
        return real(key, msg, mod)

    monkeypatch.setattr(module.hmac, "new", fake)
    first = vault.tokenize("alice", DataType.EMAIL, "a@example.com")
    second = vault.tokenize("alice", DataType.EMAIL, "b@example.com")
    assert first == "[[EMAIL_abcd]]"
    assert second == "[[EMAIL_abcd2]]"
    assert vault.resolve("alice", second).value == "b@example.com"


def test_storage_failure_raises_vault_unavailable(vault):
    vault._db.close()
    with pytest.raises(VaultUnavailable):
        vault.tokenize("alice", DataType.EMAIL, "a@example.com")
    with pytest.raises(VaultUnavailable):
        vault.known("alice")


def test_concurrent_tokenize_is_consistent(vault):
    from concurrent.futures import ThreadPoolExecutor

    values = [f"user{i}@example.com" for i in range(20)]
    with ThreadPoolExecutor(8) as pool:
        runs = list(
            pool.map(
                lambda _: [vault.tokenize("alice", DataType.EMAIL, v) for v in values], range(8)
            )
        )
    assert all(run == runs[0] for run in runs)
    assert len(vault.known("alice")) == 20


def test_corrupted_entry_fails_closed_with_typed_error(vault):
    vault.tokenize("alice", DataType.EMAIL, "a@example.com")
    vault._db.execute("UPDATE entries SET ciphertext = X'00'")
    with pytest.raises(VaultUnavailable):
        vault.known("alice")


def test_phone_with_and_without_plus_share_token(vault):
    assert vault.tokenize("alice", DataType.PHONE, "+54 11 4444 5555") == vault.tokenize(
        "alice", DataType.PHONE, "5411 4444 5555"
    )


def test_short_master_key_rejected(tmp_path):
    with pytest.raises(ValueError):
        Vault(tmp_path / "v.sqlite", b"short")


def test_unwritable_path_raises(tmp_path):
    with pytest.raises(VaultUnavailable):
        Vault(tmp_path / "missing" / "v.sqlite", b"k" * 32)
    assert sqlite3 is not None
