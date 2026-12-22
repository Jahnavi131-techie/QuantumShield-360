import time
import statistics
from core.bb84_engine import run_bb84_experiment
from core.pqc_engine import kem_encapsulate_and_decapsulate
from core.hybrid_kdf import derive_hybrid_key


def evaluate_threat(qber: float, errors: int, noise_events: int, eve_prob: float, threshold: float = 11.0) -> dict:
    """
    Transparent, explainable rule-based threat scoring engine.
    Distinguishes likely channel noise from active eavesdropping without overclaiming certainty.
    """
    score = min(100, int((qber / 25.0) * 75))
    if errors > 0:
        score = min(100, score + 8)
    if eve_prob > 0 and qber > threshold:
        score = max(score, 85)

    if qber > threshold:
        verdict = "CRITICAL: QBER Exceeded Threshold — Potential Interception or Severe Noise"
        action = "REVOKE KEY + TRIGGER ALERT + AUTO-ROTATE"
        severity = "CRITICAL"
    elif qber >= 5.0:
        verdict = "WARNING: Elevated QBER — Monitor Channel Integrity"
        action = "INCREASE QUBITS / VERIFY FIBER NOISE"
        severity = "WARNING"
    else:
        verdict = "CLEAR: Channel QBER Within Acceptable Bound"
        action = "APPROVE HYBRID KEY ESTABLISHMENT"
        severity = "SAFE"

    return {
        "score": score,
        "severity": severity,
        "verdict": verdict,
        "action": action,
        "note": "Explainable heuristic scoring (not a cryptographically verified proof of attacker absence).",
    }


def run_benchmark(trials: int = 10, num_qubits: int = 64, channel_noise: float = 0.0) -> dict:
    """Runs repeated benchmarks comparing BB84 sim, ML-KEM/stub, and Hybrid key establishment."""
    bb84_times = []
    kem_times = []
    hybrid_times = []
    qbers = []
    successes = 0

    for i in range(trials):
        t0 = time.perf_counter()
        bb84_res = run_bb84_experiment(num_qubits=num_qubits, channel_noise=channel_noise, seed=100 + i)
        t1 = time.perf_counter()
        bb84_times.append((t1 - t0) * 1000)
        qbers.append(bb84_res["qber_percent"])

        t2 = time.perf_counter()
        kem_res = kem_encapsulate_and_decapsulate()
        t3 = time.perf_counter()
        kem_times.append((t3 - t2) * 1000)

        if not bb84_res["aborted"] and bb84_res["final_key_hex"]:
            t4 = time.perf_counter()
            derive_hybrid_key(
                bb84_res["final_key_hex"],
                kem_res["shared_secret"],
                session_id=f"BENCH-{i}",
                transcript_context="benchmark",
            )
            t5 = time.perf_counter()
            hybrid_times.append(((t1 - t0) + (t3 - t2) + (t5 - t4)) * 1000)
            successes += 1

    return {
        "trials": trials,
        "num_qubits": num_qubits,
        "channel_noise": channel_noise,
        "success_rate_percent": round((successes / trials) * 100.0, 2),
        "avg_qber_percent": round(statistics.mean(qbers), 2),
        "bb84_avg_ms": round(statistics.mean(bb84_times), 3),
        "kem_avg_ms": round(statistics.mean(kem_times), 3),
        "hybrid_avg_ms": round(statistics.mean(hybrid_times), 3) if hybrid_times else 0.0,
        "note": "Simulated software latency only — not representative of physical optical QKD hardware.",
    }