import sqlite3
import hashlib
import json
from datetime import datetime
from config import DB_FILE


def _compute_row_hash(prev_hash: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha3_256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


def init_vault():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            ciphertext_b64 TEXT,
            nonce_b64 TEXT,
            num_qubits INTEGER NOT NULL,
            eve_probability REAL NOT NULL,
            channel_noise REAL NOT NULL,
            qber_percent REAL NOT NULL,
            ai_risk_score INTEGER NOT NULL,
            ai_verdict TEXT NOT NULL,
            status TEXT NOT NULL,
            key_rotated INTEGER NOT NULL,
            old_fingerprint TEXT,
            new_fingerprint TEXT,
            pqc_algorithm TEXT,
            signature_preview TEXT,
            prev_hash TEXT NOT NULL,
            row_hash TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def append_record(
    session_id: str,
    ciphertext_b64: str | None,
    nonce_b64: str | None,
    num_qubits: int,
    eve_probability: float,
    channel_noise: float,
    qber_percent: float,
    ai_risk_score: int,
    ai_verdict: str,
    status: str,
    key_rotated: bool,
    old_fingerprint: str,
    new_fingerprint: str,
    pqc_algorithm: str,
    signature_preview: str,
) -> dict:
    init_vault()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("SELECT row_hash FROM audit_vault ORDER BY id DESC LIMIT 1")
    last = cur.fetchone()
    prev_hash = last[0] if last else "GENESIS_0" * 8

    payload = {
        "session_id": session_id,
        "timestamp": now_str,
        "ciphertext_b64": ciphertext_b64,
        "num_qubits": num_qubits,
        "eve_probability": eve_probability,
        "channel_noise": channel_noise,
        "qber_percent": qber_percent,
        "ai_risk_score": ai_risk_score,
        "status": status,
        "key_rotated": 1 if key_rotated else 0,
        "old_fingerprint": old_fingerprint,
        "new_fingerprint": new_fingerprint,
        "pqc_algorithm": pqc_algorithm,
    }
    row_hash = _compute_row_hash(prev_hash, payload)

    cur.execute("""
        INSERT INTO audit_vault (
            session_id, timestamp, ciphertext_b64, nonce_b64, num_qubits,
            eve_probability, channel_noise, qber_percent, ai_risk_score,
            ai_verdict, status, key_rotated, old_fingerprint, new_fingerprint,
            pqc_algorithm, signature_preview, prev_hash, row_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        session_id, now_str, ciphertext_b64, nonce_b64, num_qubits,
        eve_probability, channel_noise, qber_percent, ai_risk_score,
        ai_verdict, status, 1 if key_rotated else 0, old_fingerprint,
        new_fingerprint, pqc_algorithm, signature_preview, prev_hash, row_hash
    ))
    conn.commit()
    record_id = cur.lastrowid
    conn.close()

    return {"id": record_id, "timestamp": now_str, "row_hash": row_hash}


def fetch_vault(limit: int = 50) -> list[dict]:
    init_vault()
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_vault ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def verify_hash_chain() -> dict:
    init_vault()
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_vault ORDER BY id ASC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()

    expected_prev = "GENESIS_0" * 8
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return {"intact": False, "checked_rows": len(rows), "broken_at_id": r["id"], "reason": "prev_hash mismatch"}

        payload = {
            "session_id": r["session_id"],
            "timestamp": r["timestamp"],
            "ciphertext_b64": r["ciphertext_b64"],
            "num_qubits": r["num_qubits"],
            "eve_probability": r["eve_probability"],
            "channel_noise": r["channel_noise"],
            "qber_percent": r["qber_percent"],
            "ai_risk_score": r["ai_risk_score"],
            "status": r["status"],
            "key_rotated": r["key_rotated"],
            "old_fingerprint": r["old_fingerprint"],
            "new_fingerprint": r["new_fingerprint"],
            "pqc_algorithm": r["pqc_algorithm"],
        }
        recomputed = _compute_row_hash(r["prev_hash"], payload)
        if recomputed != r["row_hash"]:
            return {"intact": False, "checked_rows": len(rows), "broken_at_id": r["id"], "reason": "row_hash mismatch"}
        expected_prev = r["row_hash"]

    return {"intact": True, "checked_rows": len(rows), "latest_hash": expected_prev[:16].upper() if rows else "EMPTY"}