"""NIST post-quantum operations backed by pqcrypto 1.0.0 (FIPS 203/205).

The selected SLH-DSA-SHA2-128f parameter set favors signing speed for an
interactive academic demo. It is not a claim of production suitability.
"""
from pqcrypto.kem.ml_kem_768 import keygen as kem_keygen, encaps as kem_encaps, decaps as kem_decaps
from pqcrypto.sign.slh_dsa_sha2_128f import keygen as sig_keygen, sign as sig_sign, verify as sig_verify

SIGNATURE_ALGORITHM = "SLH-DSA-SHA2-128f (FIPS 205)"
KEM_ALGORITHM = "ML-KEM-768 (FIPS 203)"


def generate_signature_keypair() -> tuple[bytes, bytes]:
    return sig_keygen()


def sign(private_key: bytes, message: bytes) -> bytes:
    return sig_sign(private_key, message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        sig_verify(public_key, message, signature)
        return True
    except Exception:
        return False


def generate_kem_keypair() -> tuple[bytes, bytes]:
    return kem_keygen()


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    return kem_encaps(public_key)


def decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    return kem_decaps(private_key, ciphertext)
