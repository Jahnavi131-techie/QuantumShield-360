import random

class SimpleQubit:
    def __init__(self):
        self.state = 0  # 0:|0>, 1:|1>, 2:|+>, 3:|->

    def x(self):
        if self.state == 0: self.state = 1
        elif self.state == 1: self.state = 0

    def h(self):
        mapping = {0: 2, 1: 3, 2: 0, 3: 1}
        self.state = mapping[self.state]

    def measure(self) -> int:
        if self.state in (0, 1):
            return self.state
        result = random.randint(0, 1)
        self.state = result
        return result


def get_symbol(bit: int, basis: int) -> str:
    if basis == 0:
        return "↑ (|0⟩)" if bit == 0 else "→ (|1⟩)"
    return "↗ (|+⟩)" if bit == 0 else "↖ (|-⟩)"


def run_bb84_detailed(num_qubits: int = 32, eve_present: bool = False):
    alice_bits = [random.randint(0, 1) for _ in range(num_qubits)]
    alice_bases = [random.randint(0, 1) for _ in range(num_qubits)]
    bob_bases = [random.randint(0, 1) for _ in range(num_qubits)]
    eve_bases = [random.randint(0, 1) for _ in range(num_qubits)] if eve_present else None

    photon_logs = []
    alice_sifted = []
    bob_sifted = []

    for i in range(num_qubits):
        q = SimpleQubit()
        if alice_bits[i] == 1:
            q.x()
        if alice_bases[i] == 1:
            q.h()

        eve_bit = None
        eve_basis_str = "-"
        if eve_present:
            if eve_bases[i] == 1:
                q.h()
            eve_bit = q.measure()
            eve_basis_str = "+" if eve_bases[i] == 0 else "×"
            # Eve re-encodes and forwards
            q = SimpleQubit()
            if eve_bit == 1:
                q.x()
            if eve_bases[i] == 1:
                q.h()

        if bob_bases[i] == 1:
            q.h()
        bob_bit = q.measure()

        matched = alice_bases[i] == bob_bases[i]
        error_here = False
        if matched:
            alice_sifted.append(alice_bits[i])
            bob_sifted.append(bob_bit)
            if alice_bits[i] != bob_bit:
                error_here = True

        photon_logs.append({
            "index": i + 1,
            "alice_bit": alice_bits[i],
            "alice_basis": "+" if alice_bases[i] == 0 else "×",
            "photon_state": get_symbol(alice_bits[i], alice_bases[i]),
            "eve_basis": eve_basis_str,
            "eve_bit": "-" if eve_bit is None else str(eve_bit),
            "bob_basis": "+" if bob_bases[i] == 0 else "×",
            "bob_bit": bob_bit,
            "matched": matched,
            "error": error_here
        })

    if not alice_sifted:
        return {"error": "No matching bases"}

    errors = sum(1 for a, b in zip(alice_sifted, bob_sifted) if a != b)
    qber = round((errors / len(alice_sifted)) * 100, 2)
    compromised = qber > 11.0

    return {
        "num_qubits": num_qubits,
        "eve_present": eve_present,
        "sifted_key_length": len(alice_sifted),
        "alice_key": "".join(map(str, alice_sifted)),
        "bob_key": "".join(map(str, bob_sifted)),
        "errors": errors,
        "qber_percent": qber,
        "threshold": 11.0,
        "compromised": compromised,
        "status": "ALERT: Eavesdropper (Eve) Detected! Key Discarded." if compromised else "SECURE: Quantum Key Established Safely!",
        "logs": photon_logs
    }