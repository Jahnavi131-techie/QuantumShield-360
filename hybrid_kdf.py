import hashlib
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def derive_hybrid_key(
    bb84_key_hex: str,
    pqc_shared_secret: bytes,
    session_id: str,
    transcript_context: str,
) -> tuple[bytes, str]:
    bb84_bytes = bytes.fromhex(bb84_key_hex)
    ikm = (
        len(bb84_bytes).to_bytes(4, "big")
        + bb84_bytes
        + len(pqc_shared_secret).to_bytes(4, "big")
        + pqc_shared_secret
    )
    info = f"QuantumShield360-Hybrid-v1|{session_id}|{transcript_context}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hashlib.sha3_256(session_id.encode("utf-8")).digest(),
        info=info,
    )
    final_key = hkdf.derive(ikm)
    fingerprint = hashlib.sha3_256(final_key).hexdigest()[:16].upper()
    return final_key, fingerprint