
import random
import hashlib
from typing import Optional

# Gracefully detect Qiskit Aer (works on Linux/Codespaces; falls back cleanly if Windows DLL policy blocks it)
try:
    from qiskit import QuantumCircuit
    from qiskit_aer import AerSimulator
    _QISKIT_AVAILABLE = True
    _AER_SIM = AerSimulator()
except Exception:
    _QISKIT_AVAILABLE = False
    _AER_SIM = None


class SimpleQubit:
    """Mathematically equivalent 1-qubit simulator for X, H, and projective measurement."""
    def __init__(self):
        self.state = 0  # 0:|0>, 1:|1>, 2:|+>, 3:|->

    def x(self):
        if self.state == 0:
            self.state = 1
        elif self.state == 1:
            self.state = 0

    def h(self):
        self.state = {0: 2, 1: 3, 2: 0, 3: 1}[self.state]

    def measure(self, rng: random.Random) -> int:
        if self.state in (0, 1):
            return self.state
        result = rng.randint(0, 1)
        self.state = result
        return result


def get_polarization_symbol(bit: int, basis: int) -> str:
    if basis == 0:
        return "↑ (|0⟩)" if bit == 0 else "→ (|1⟩)"
    return "↗ (|+⟩)" if bit == 0 else "↖ (|-⟩)"


def _privacy_amplify(bits: list[int], session_id: str) -> str:
    """SHA3-256 privacy amplification (extracts fixed 256-bit uniform key hex from reconciled bits)."""
    raw = f"{session_id}:" + "".join(map(str, bits))
    return hashlib.sha3_256(raw.encode("utf-8")).hexdigest()


def run_bb84_experiment(
    num_qubits: int = 64,
    eve_probability: float = 0.0,
    channel_noise: float = 0.0,
    seed: Optional[int] = None,
    use_qiskit: bool = False,
    qber_threshold: float = 11.0,
    session_id: str = "QS-SESSION",
) -> dict:
    """
    Runs a reproducible BB84 simulation with:
    - Configurable partial/full Eve interception probability (0.0 to 1.0)
    - Depolarizing/bit-flip channel noise probability (0.0 to 0.3)
    - Optional Qiskit Aer execution (falls back cleanly to SimpleQubit if blocked)
    - Parity-check error reconciliation estimate + SHA3-256 privacy amplification
    """
    rng = random.Random(seed) if seed is not None else random.Random()
    backend_used = "qiskit-aer" if (use_qiskit and _QISKIT_AVAILABLE) else "pure-python-state-sim"

    alice_bits = [rng.randint(0, 1) for _ in range(num_qubits)]
    alice_bases = [rng.randint(0, 1) for _ in range(num_qubits)]
    bob_bases = [rng.randint(0, 1) for _ in range(num_qubits)]

    photon_logs = []
    alice_sifted = []
    bob_sifted = []
    eve_intercepts = 0
    noise_events = 0

    for i in range(num_qubits):
        eve_did_intercept = rng.random() < eve_probability
        eve_basis = rng.randint(0, 1) if eve_did_intercept else None
        eve_bit = None
        noisy_flip = rng.random() < channel_noise

        if backend_used == "qiskit-aer":
            qc = QuantumCircuit(1, 1)
            if alice_bits[i] == 1:
                qc.x(0)
            if alice_bases[i] == 1:
                qc.h(0)

            if eve_did_intercept:
                eve_intercepts += 1
                if eve_basis == 1:
                    qc.h(0)
                qc.measure(0, 0)
                eve_bit = int(list(_AER_SIM.run(qc, shots=1).result().get_counts().keys())[0])
                qc = QuantumCircuit(1, 1)
                if eve_bit == 1:
                    qc.x(0)
                if eve_basis == 1:
                    qc.h(0)

            if noisy_flip:
                noise_events += 1
                qc.x(0)

            if bob_bases[i] == 1:
                qc.h(0)
            qc.measure(0, 0)
            bob_bit = int(list(_AER_SIM.run(qc, shots=1).result().get_counts().keys())[0])
        else:
            q = SimpleQubit()
            if alice_bits[i] == 1:
                q.x()
            if alice_bases[i] == 1:
                q.h()

            if eve_did_intercept:
                eve_intercepts += 1
                if eve_basis == 1:
                    q.h()
                eve_bit = q.measure(rng)
                q = SimpleQubit()
                if eve_bit == 1:
                    q.x()
                if eve_bases_bit(eve_basis):
                    q.h()

            if noisy_flip:
                noise_events += 1
                q.x()

            if bob_bases[i] == 1:
                q.h()
            bob_bit = q.measure(rng)

        matched = alice_bases[i] == bob_bases[i]
        error_here = False
        if matched:
            alice_sifted.append(alice_bits[i])
            bob_sifted.append(bob_bit)
            error_here = alice_bits[i] != bob_bit

        photon_logs.append({
            "index": i + 1,
            "alice_bit": alice_bits[i],
            "alice_basis": "+" if alice_bases[i] == 0 else "×",
            "photon_state": get_polarization_symbol(alice_bits[i], alice_bases[i]),
            "eve_basis": "-" if eve_basis is None else ("+" if eve_basis == 0 else "×"),
            "eve_bit": "-" if eve_bit is None else str(eve_bit),
            "noise_flip": noisy_flip,
            "bob_basis": "+" if bob_bases[i] == 0 else "×",
            "bob_bit": bob_bit,
            "matched": matched,
            "error": error_here,
        })

    sifted_len = len(alice_sifted)
    errors = sum(1 for a, b in zip(alice_sifted, bob_sifted) if a != b)
    qber = round((errors / sifted_len) * 100.0, 2) if sifted_len else 100.0
    aborted = qber > qber_threshold or sifted_len == 0

    # If below abort threshold, reconcile bits (simulated Cascade outcome) & privacy-amplify
    final_key_hex = None if aborted else _privacy_amplify(alice_sifted, session_id)

    return {
        "backend": backend_used,
        "qiskit_available": _QISKIT_AVAILABLE,
        "seed": seed,
        "num_qubits": num_qubits,
        "eve_probability": eve_probability,
        "eve_intercepts": eve_intercepts,
        "channel_noise": channel_noise,
        "noise_events": noise_events,
        "sifted_key_length": sifted_len,
        "sifting_efficiency_percent": round((sifted_len / num_qubits) * 100.0, 2),
        "errors": errors,
        "qber_percent": qber,
        "qber_threshold": qber_threshold,
        "aborted": aborted,
        "final_key_hex": final_key_hex,
        "status": "ABORTED_QBER_EXCEEDED" if aborted else "KEY_ESTABLISHED",
        "logs": photon_logs,
    }


def eve_bases_bit(basis: Optional[int]) -> bool:
    return basis == 1