import os

APP_NAME = "QuantumShield 360 – Sovereign Intelligence Edition"
DB_FILE = os.getenv("QS_DB_FILE", "quantum_history.db")
QBER_ABORT_THRESHOLD = float(os.getenv("QS_QBER_THRESHOLD", "11.0"))
DEFAULT_QUBITS = int(os.getenv("QS_DEFAULT_QUBITS", "64"))
SESSION_TTL_SECONDS = int(os.getenv("QS_SESSION_TTL", "300"))