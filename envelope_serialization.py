"""Canonical versioned serialization for hybrid recipient DEK envelopes."""

import json

from crypto_core.hybrid import ALGORITHM_SUITE, PROTOCOL_VERSION, envelope_context


ENVELOPE_VERSION = 2
_FIELDS = {"envelope_version", "algorithm_suite", "context", "x25519_ephemeral_public",
           "mlkem_ciphertext", "hkdf_salt", "wrap_nonce", "wrapped_dek"}


def _validate_context_types(context: dict) -> None:
    for key in ("file_id", "recipient_id", "mlkem_key_id", "x25519_key_id"):
        if not isinstance(context.get(key), str) or not context[key]:
            raise ValueError("Hybrid envelope identity context is invalid.")
    if type(context.get("object_version")) is not int or context["object_version"] < 1:
        raise ValueError("Hybrid envelope object version is invalid.")
    fingerprint = context.get("recipient_fingerprint")
    if not isinstance(fingerprint, str) or len(fingerprint) != 64:
        raise ValueError("Hybrid envelope recipient fingerprint is invalid.")
    bytes.fromhex(fingerprint)


def serialize_hybrid_envelope(context: dict, ephemeral_public: bytes, kem_ciphertext: bytes,
                              salt: bytes, wrap_nonce: bytes, wrapped_dek: bytes) -> bytes:
    _validate_context_types(context)
    if (context.get("protocol_version") != PROTOCOL_VERSION or
            context.get("algorithm_suite") != ALGORITHM_SUITE or
            len(ephemeral_public) != 32 or len(salt) != 32 or len(wrap_nonce) != 12 or
            len(kem_ciphertext) != 1088 or len(wrapped_dek) != 48):
        raise ValueError("Invalid hybrid envelope serialization inputs.")
    expected_context = envelope_context(context["file_id"], context["object_version"],
        context["recipient_id"], context["mlkem_key_id"], context["x25519_key_id"],
        context["recipient_fingerprint"], ephemeral_public, kem_ciphertext, salt)
    if context != expected_context:
        raise ValueError("Hybrid envelope context does not match its encoded fields.")
    document = {"envelope_version": ENVELOPE_VERSION, "algorithm_suite": ALGORITHM_SUITE,
        "context": context, "x25519_ephemeral_public": ephemeral_public.hex(),
        "mlkem_ciphertext": kem_ciphertext.hex(), "hkdf_salt": salt.hex(),
        "wrap_nonce": wrap_nonce.hex(), "wrapped_dek": wrapped_dek.hex()}
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def parse_hybrid_envelope(serialized: bytes) -> dict:
    try:
        document = json.loads(bytes(serialized).decode("utf-8"))
        if (not isinstance(document, dict) or set(document) != _FIELDS or
                document["envelope_version"] != ENVELOPE_VERSION or
                document["algorithm_suite"] != ALGORITHM_SUITE or
                not isinstance(document["context"], dict)):
            raise ValueError
        context = document["context"]
        _validate_context_types(context)
        ephemeral = bytes.fromhex(document["x25519_ephemeral_public"])
        ciphertext = bytes.fromhex(document["mlkem_ciphertext"])
        salt = bytes.fromhex(document["hkdf_salt"])
        nonce = bytes.fromhex(document["wrap_nonce"])
        wrapped = bytes.fromhex(document["wrapped_dek"])
        if len(ephemeral) != 32 or len(ciphertext) != 1088 or len(salt) != 32 or len(nonce) != 12 or len(wrapped) != 48:
            raise ValueError
        expected = envelope_context(context["file_id"], context["object_version"],
            context["recipient_id"], context["mlkem_key_id"], context["x25519_key_id"],
            context["recipient_fingerprint"], ephemeral, ciphertext, salt)
        if context != expected:
            raise ValueError
        return {"context": context, "x25519_ephemeral_public": ephemeral,
                "mlkem_ciphertext": ciphertext, "hkdf_salt": salt,
                "wrap_nonce": nonce, "wrapped_dek": wrapped}
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed or unsupported hybrid envelope serialization.") from exc
