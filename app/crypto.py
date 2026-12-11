"""Key derivation (Argon2id) and authenticated encryption (XChaCha20-Poly1305)."""

from __future__ import annotations

import json

import nacl.bindings as nb
import nacl.exceptions
import nacl.pwhash.argon2id as argon2id
import nacl.utils

KEY_BYTES = nb.crypto_aead_xchacha20poly1305_ietf_KEYBYTES
NONCE_BYTES = nb.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
SALT_BYTES = argon2id.SALTBYTES

KDF_PROFILES = {
    "sensitive": (argon2id.OPSLIMIT_SENSITIVE, argon2id.MEMLIMIT_SENSITIVE),
    "moderate": (argon2id.OPSLIMIT_MODERATE, argon2id.MEMLIMIT_MODERATE),
    "interactive": (argon2id.OPSLIMIT_INTERACTIVE, argon2id.MEMLIMIT_INTERACTIVE),
    "min": (argon2id.OPSLIMIT_MIN, argon2id.MEMLIMIT_MIN),  # tests only
}

VERIFIER_PLAINTEXT = b"credential-gateway:verifier:v1"


class DecryptionError(Exception):
    pass


def new_salt() -> bytes:
    return nacl.utils.random(SALT_BYTES)


def derive_key(passphrase: str, salt: bytes, opslimit: int, memlimit: int) -> bytearray:
    key = argon2id.kdf(KEY_BYTES, passphrase.encode("utf-8"), salt, opslimit=opslimit, memlimit=memlimit)
    return bytearray(key)  # mutable so it can be zeroed on lock


def encrypt(key: bytes | bytearray, plaintext: bytes, aad: bytes) -> bytes:
    nonce = nacl.utils.random(NONCE_BYTES)
    return nonce + nb.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, bytes(key))


def decrypt(key: bytes | bytearray, blob: bytes, aad: bytes) -> bytes:
    nonce, ct = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    try:
        return nb.crypto_aead_xchacha20poly1305_ietf_decrypt(ct, aad, nonce, bytes(key))
    except nacl.exceptions.CryptoError as exc:
        raise DecryptionError("decryption failed") from exc


def device_aad(device_id: str) -> bytes:
    """Binds a ciphertext to its device row so blobs cannot be swapped between devices."""
    return f"device-secrets:{device_id}".encode()


def encrypt_secrets(key: bytes | bytearray, device_id: str, secrets: dict) -> bytes:
    clean = {k: v for k, v in secrets.items() if v}
    return encrypt(key, json.dumps(clean).encode(), device_aad(device_id))


def decrypt_secrets(key: bytes | bytearray, device_id: str, blob: bytes | None) -> dict:
    if not blob:
        return {}
    return json.loads(decrypt(key, blob, device_aad(device_id)))
