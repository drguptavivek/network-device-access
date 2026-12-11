import pytest

from app import crypto


def key():
    return crypto.derive_key("correct horse battery staple", b"s" * crypto.SALT_BYTES,
                             *crypto.KDF_PROFILES["min"])


def test_derivation_is_deterministic_and_salted():
    k1 = key()
    assert k1 == key()
    k2 = crypto.derive_key("correct horse battery staple", b"t" * crypto.SALT_BYTES, *crypto.KDF_PROFILES["min"])
    assert k1 != k2 and len(k1) == crypto.KEY_BYTES


def test_secret_roundtrip_and_ciphertext_hides_plaintext():
    blob = crypto.encrypt_secrets(key(), "sw1", {"password": "hunter2-secret", "api_token": ""})
    assert b"hunter2-secret" not in blob
    assert crypto.decrypt_secrets(key(), "sw1", blob) == {"password": "hunter2-secret"}


def test_wrong_key_fails():
    blob = crypto.encrypt_secrets(key(), "sw1", {"password": "x"})
    other = crypto.derive_key("another passphrase!!", b"s" * crypto.SALT_BYTES, *crypto.KDF_PROFILES["min"])
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_secrets(other, "sw1", blob)


def test_ciphertext_is_bound_to_device():
    blob = crypto.encrypt_secrets(key(), "sw1", {"password": "x"})
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_secrets(key(), "sw2", blob)


def test_tampering_detected():
    blob = bytearray(crypto.encrypt_secrets(key(), "sw1", {"password": "x"}))
    blob[-1] ^= 1
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_secrets(key(), "sw1", bytes(blob))
