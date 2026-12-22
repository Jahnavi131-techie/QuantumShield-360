import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.bb84_engine import run_bb84_experiment
from core.pqc_engine import kem_encapsulate_and_decapsulate, encrypt_aes_gcm, decrypt_aes_gcm
from core.hybrid_kdf import derive_hybrid_key
from core.vault import verify_hash_chain


def test_bb84_reproducible_clean():
    r1 = run_bb84_experiment(num_qubits=64, eve_probability=0.0, channel_noise=0.0, seed=42)
    r2 = run_bb84_experiment(num_qubits=64, eve_probability=0.0, channel_noise=0.0, seed=42)
    assert r1["qber_percent"] == 0.0
    assert r1["final_key_hex"] == r2["final_key_hex"]


def test_bb84_eve_raises_qber():
    r = run_bb84_experiment(num_qubits=128, eve_probability=1.0, channel_noise=0.0, seed=7)
    assert r["qber_percent"] > 11.0
    assert r["aborted"] is True


def test_hybrid_kdf_and_aes_gcm():
    bb84 = run_bb84_experiment(num_qubits=64, eve_probability=0.0, seed=1)
    kem = kem_encapsulate_and_decapsulate()
    key, fp = derive_hybrid_key(bb84["final_key_hex"], kem["shared_secret"], "S1", "ctx")
    ct, nonce = encrypt_aes_gcm(key, "RTGS ₹25,00,000", aad="S1")
    pt = decrypt_aes_gcm(key, ct, nonce, aad="S1")
    assert pt == "RTGS ₹25,00,000"
    assert len(fp) == 16


def test_vault_chain():
    result = verify_hash_chain()
    assert "intact" in result


if __name__ == "__main__":
    test_bb84_reproducible_clean()
    test_bb84_eve_raises_qber()
    test_hybrid_kdf_and_aes_gcm()
    test_vault_chain()
    print("ALL CORE TESTS PASSED!")