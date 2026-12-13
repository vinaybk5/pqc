"""AES-256-GCM helpers. AESGCM returns ciphertext with its tag appended."""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(12)
    combined = AESGCM(key).encrypt(nonce, plaintext, aad)
    return combined[:-16], nonce, combined[-16:]


def decrypt(key: bytes, ciphertext: bytes, nonce: bytes, tag: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
