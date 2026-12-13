"""Standards-based hybrid X25519 + ML-KEM-768 envelope key derivation."""
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto_core.pqc import decapsulate, encapsulate

PROTOCOL_VERSION = 2
X25519_ALGORITHM = "X25519"
KEM_ALGORITHM = "ML-KEM-768"
KDF_ALGORITHM = "HKDF-SHA-256"
AEAD_ALGORITHM = "AES-256-GCM"
ALGORITHM_SUITE = "X25519+ML-KEM-768+HKDF-SHA-256+AES-256-GCM"


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def public_bytes(public_key: x25519.X25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def private_bytes(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())


def generate_x25519_keypair() -> tuple[bytes, bytes]:
    private = x25519.X25519PrivateKey.generate()
    return public_bytes(private.public_key()), private_bytes(private)


def recipient_fingerprint(x25519_public: bytes, mlkem_public: bytes) -> str:
    return hashlib.sha256(b"QCS-HYBRID-RECIPIENT-KEYS-v1\x00" +
                          len(x25519_public).to_bytes(4, "big") + x25519_public +
                          len(mlkem_public).to_bytes(4, "big") + mlkem_public).hexdigest()


def envelope_context(file_id: str, version: int, recipient_id: str, kem_key_id: str,
                     x25519_key_id: str, fingerprint: str, ephemeral_public: bytes,
                     kem_ciphertext: bytes, salt: bytes) -> dict:
    return {
        "domain": "QCS-HYBRID-DEK-ENVELOPE-v2",
        "protocol_version": PROTOCOL_VERSION,
        "algorithm_suite": ALGORITHM_SUITE,
        "algorithms": {"key_agreement": X25519_ALGORITHM, "kem": KEM_ALGORITHM,
                       "kdf": KDF_ALGORITHM, "aead": AEAD_ALGORITHM},
        "file_id": file_id,
        "object_version": version,
        "recipient_id": recipient_id,
        "mlkem_key_id": kem_key_id,
        "x25519_key_id": x25519_key_id,
        "recipient_fingerprint": fingerprint,
        "x25519_ephemeral_public_sha256": hashlib.sha256(ephemeral_public).hexdigest(),
        "mlkem_ciphertext_sha256": hashlib.sha256(kem_ciphertext).hexdigest(),
        "hkdf_salt": salt.hex(),
    }


def _combine_secrets(x_secret: bytes, kem_secret: bytes) -> bytes:
    # Length-delimited binary encoding prevents ambiguity and binds both inputs.
    return (b"QCS-HYBRID-IKM-v1\x00" + len(x_secret).to_bytes(2, "big") + x_secret +
            len(kem_secret).to_bytes(2, "big") + kem_secret)


def derive_hybrid_kek(x_secret: bytes, kem_secret: bytes, salt: bytes, context: dict) -> bytes:
    if len(x_secret) != 32 or len(kem_secret) != 32 or len(salt) != 32:
        raise ValueError("Unsupported hybrid secret or salt dimensions.")
    if context.get("protocol_version") != PROTOCOL_VERSION or context.get("algorithm_suite") != ALGORITHM_SUITE:
        raise ValueError("Unsupported hybrid protocol or algorithm suite.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"QCS-HYBRID-DEK-KEK-v1\x00" + canonical(context)).derive(
                    _combine_secrets(x_secret, kem_secret))


def encapsulate_hybrid(x25519_recipient_public: bytes, mlkem_recipient_public: bytes,
                       *, file_id: str, version: int, recipient_id: str,
                       kem_key_id: str, x25519_key_id: str,
                       salt: bytes) -> tuple[bytes, bytes, bytes, str, dict]:
    if len(x25519_recipient_public) != 32:
        raise ValueError("Invalid X25519 public key length.")
    recipient_x = x25519.X25519PublicKey.from_public_bytes(x25519_recipient_public)
    ephemeral = x25519.X25519PrivateKey.generate()
    ephemeral_public = public_bytes(ephemeral.public_key())
    x_secret = ephemeral.exchange(recipient_x)
    kem_ciphertext, kem_secret = encapsulate(mlkem_recipient_public)
    fingerprint = recipient_fingerprint(x25519_recipient_public, mlkem_recipient_public)
    context = envelope_context(file_id, version, recipient_id, kem_key_id, x25519_key_id,
                               fingerprint, ephemeral_public, kem_ciphertext, salt)
    kek = derive_hybrid_kek(x_secret, kem_secret, salt, context)
    return ephemeral_public, kem_ciphertext, kek, fingerprint, context


def decapsulate_hybrid(x25519_recipient_private: bytes, x25519_ephemeral_public: bytes,
                       mlkem_recipient_private: bytes, kem_ciphertext: bytes,
                       *, file_id: str, version: int, recipient_id: str,
                       kem_key_id: str, x25519_key_id: str,
                       x25519_recipient_public: bytes, mlkem_recipient_public: bytes,
                       fingerprint: str, salt: bytes, protocol_version: int,
                       algorithm_suite: str) -> tuple[bytes, dict]:
    if protocol_version != PROTOCOL_VERSION or algorithm_suite != ALGORITHM_SUITE:
        raise ValueError("Unsupported hybrid envelope version or algorithm suite.")
    expected_fingerprint = recipient_fingerprint(x25519_recipient_public, mlkem_recipient_public)
    if fingerprint != expected_fingerprint:
        raise ValueError("Hybrid recipient key fingerprint mismatch.")
    if len(x25519_recipient_private) != 32 or len(x25519_ephemeral_public) != 32:
        raise ValueError("Invalid X25519 key length.")
    recipient_private = x25519.X25519PrivateKey.from_private_bytes(x25519_recipient_private)
    ephemeral_public = x25519.X25519PublicKey.from_public_bytes(x25519_ephemeral_public)
    x_secret = recipient_private.exchange(ephemeral_public)
    kem_secret = decapsulate(mlkem_recipient_private, kem_ciphertext)
    context = envelope_context(file_id, version, recipient_id, kem_key_id, x25519_key_id,
                               fingerprint, x25519_ephemeral_public, kem_ciphertext, salt)
    return derive_hybrid_kek(x_secret, kem_secret, salt, context), context

