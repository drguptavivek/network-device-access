from datetime import UTC, datetime, timedelta

import pytest

from app.db import Database
from app.vault import BadPassphrase, RateLimited, Vault, VaultLocked

from .conftest import PASSPHRASE, make_settings


@pytest.fixture
def vault(tmp_path):
    s = make_settings(tmp_path)
    return Vault(s, Database(s.db_path))


def test_weak_passphrases_rejected(vault):
    for weak in ("short", "123456789012345", "aaaaaaaaaaaaaaa"):
        with pytest.raises(BadPassphrase):
            vault.initialize(weak)
    assert not vault.initialized


def test_initialize_unlock_lock(vault, tmp_path):
    vault.initialize(PASSPHRASE)
    assert vault.unlocked
    vault.lock()
    assert not vault.unlocked
    with pytest.raises(VaultLocked):
        vault.key()
    with pytest.raises(BadPassphrase):
        vault.unlock("wrong passphrase entirely")
    vault.unlock(PASSPHRASE)
    assert vault.unlocked


def test_salt_and_key_not_plaintext_on_disk(vault, tmp_path):
    vault.initialize(PASSPHRASE)
    raw = (tmp_path / "gateway.db").read_bytes()
    assert PASSPHRASE.encode() not in raw
    assert bytes(vault.key()) not in raw


def test_rate_limit_after_repeated_failures(vault):
    vault.initialize(PASSPHRASE)
    vault.lock()
    for _ in range(Vault.FREE_ATTEMPTS):
        with pytest.raises(BadPassphrase):
            vault.unlock("not the passphrase")
    with pytest.raises(RateLimited):
        vault.unlock(PASSPHRASE)  # even the right passphrase waits out the backoff


def test_token_expiry_and_revocation(vault):
    vault.initialize(PASSPHRASE)
    raw, tok = vault.create_token("a", 60, None)
    assert vault.authenticate(raw) is tok
    tok.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert vault.authenticate(raw) is None
    raw2, tok2 = vault.create_token("b", 60, None)
    assert vault.revoke_token(tok2.id)
    assert vault.authenticate(raw2) is None


def test_token_ttl_is_capped(vault):
    vault.initialize(PASSPHRASE)
    _, tok = vault.create_token("a", 10**9, None)
    assert tok.expires_at - tok.created_at <= timedelta(minutes=vault.settings.max_token_ttl_minutes)


def test_device_restriction(vault):
    vault.initialize(PASSPHRASE)
    _, tok = vault.create_token("a", 60, ["sw1"])
    assert tok.allows("sw1") and not tok.allows("sw2")


def test_lock_and_restart_invalidate_tokens(vault, tmp_path):
    vault.initialize(PASSPHRASE)
    raw, _ = vault.create_token("a", 60, None)
    vault.lock()
    vault.unlock(PASSPHRASE)
    assert vault.authenticate(raw) is None

    raw, _ = vault.create_token("b", 60, None)
    s = make_settings(tmp_path)
    restarted = Vault(s, Database(s.db_path))
    assert restarted.initialized and not restarted.unlocked
    restarted.unlock(PASSPHRASE)
    assert restarted.authenticate(raw) is None


def test_token_hash_only_in_memory(vault):
    vault.initialize(PASSPHRASE)
    raw, tok = vault.create_token("a", 60, None)
    assert raw not in repr(tok)
