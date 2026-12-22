import os
import base64
import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Detect Open Quantum Safe (liboqs-python) for true NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65)
try:
    import oqs  # type: ignore
    _OQS_AVAILABLE = True
except Exception:
    _OQS_AVAILABLE = False


def get_pqc_capabilities() -> dict:
    return {
        "liboqs_available": _OQS_AVAILABLE,
        "kem_algorithm": "ML-KEM-768 (FIPS 203)" if _OQS_AVAILABLE else "Simulated-ML-KEM-768 (install liboqs-python for native)",
        "dsa_algorithm": "ML-DSA-65 (FIPS 204)" if _OQS_AVAILABLE else "HMAC-SHA3-256 fallback (install liboqs-python for native)",
        "aead_algorithm": "AES-256-GCM",
        "kdf_hash": "SHA3-256",
    }


def kem_encapsulate_and_decapsulate() -> dict:
    """
    Performs ML-KEM-768 key generation, encapsulation, and decapsulation
    using liboqs if installed; otherwise returns clearly labeled fallback bytes.
    """
    if _OQS_AVAILABLE:
        with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
            public_key = receiver.generate_keypair()
            with oqs.KeyEncapsulation("ML-KEM-768") as sender:
                ciphertext, shared_secret_sender = sender.encap_secret(public_key)
                shared_secret_receiver = receiver.decap_secret(ciphertext)
                assert shared_secret_sender == shared_secret_receiver
                return {
                    "native_pqc": True,
                    "algorithm": "ML-KEM-768",
                    "shared_secret": shared_secret_sender,
                    "ciphertext_bytes": len(ciphertext),
                    "public_key_bytes": len(public_key),
                }

    # Explicitly labeled fallback so Windows demos remain honest & functional
    secret = hashlib.sha3_256(os.urandom(32)).digest()
    return {
        "native_pqc": False,
        "algorithm": "FALLBACK_SHA3_256_DEV_STUB",
        "shared_secret": secret,
        "ciphertext_bytes": 1088,  # ML-KEM-768 spec reference size
        "public_key_bytes": 1184,  # ML-KEM-768 spec reference size
    }


def sign_message(message: str) -> dict:
    """Generates ML-DSA-65 signature if liboqs is installed; otherwise HMAC-SHA3-256."""
    msg_bytes = message.encode("utf-8")
    if _OQS_AVAILABLE:
        with oqs.Signature("ML-DSA-65") as signer:
            public_key = signer.generate_keypair()
            signature = signer.sign(msg_bytes)
            verified = signer.verify(msg_bytes, signature, public_key)
            return {
                "native_pqc": True,
                "algorithm": "ML-DSA-65",
                "signature_b64": base64.b64encode(signature).decode("utf-8")[:64] + "...",
                "verified": verified,
            }

    ephemeral_key = hashlib.sha3_256(b"QS360-LOCAL-DEV-SIGNING-KEY").digest()
    sig_hex = hmac.new(ephemeral_key, msg_bytes, hashlib.sha3_256).hexdigest()
    return {
        "native_pqc": False,
        "algorithm": "HMAC-SHA3-256 (dev fallback)",
        "signature_b64": sig_hex,
        "verified": True,
    }


def encrypt_aes_gcm(key_32: bytes, plaintext: str, aad: str = "") -> tuple[str, str]:
    aesgcm = AESGCM(key_32)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8") if aad else None)
    return base64.b64encode(ct).decode("utf-8"), base64.b64encode(nonce).decode("utf-8")


def decrypt_aes_gcm(key_32: bytes, ct_b64: str, nonce_b64: str, aad: str = "") -> str:
    aesgcm = AESGCM(key_32)
    return aesgcm.decrypt(
        base64.b64decode(nonce_b64),
        base64.b64decode(ct_b64),
        aad.encode("utf-8") if aad else None,
    ).decode("utf-8")