import io
import csv
import uuid
import hashlib
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from config import APP_NAME, QBER_ABORT_THRESHOLD, DEFAULT_QUBITS
from core.bb84_engine import run_bb84_experiment
from core.pqc_engine import (
    get_pqc_capabilities,
    kem_encapsulate_and_decapsulate,
    sign_message,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
)
from core.hybrid_kdf import derive_hybrid_key
from core.vault import init_vault, append_record, fetch_vault, verify_hash_chain
from core.analytics import evaluate_threat, run_benchmark

app = FastAPI(title=APP_NAME)
templates = Jinja2Templates(directory="templates")
init_vault()


class TransmitRequest(BaseModel):
    message: str = "RTGS Settlement: ₹25,00,000 | HDFC -> SBI"
    num_qubits: int = Field(default=DEFAULT_QUBITS, ge=16, le=256)
    eve_present: bool = False
    eve_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    channel_noise: float = Field(default=0.0, ge=0.0, le=0.25)
    seed: int | None = None
    auto_rotate: bool = True
    use_qiskit: bool = False


class BenchmarkRequest(BaseModel):
    trials: int = Field(default=10, ge=1, le=50)
    num_qubits: int = Field(default=64, ge=16, le=128)
    channel_noise: float = Field(default=0.02, ge=0.0, le=0.2)


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


@app.get("/api/capabilities")
async def capabilities():
    return {
        "app": APP_NAME,
        "qber_threshold": QBER_ABORT_THRESHOLD,
        "pqc": get_pqc_capabilities(),
    }


@app.post("/api/transmit")
async def transmit(req: TransmitRequest):
    session_id = f"QS-{uuid.uuid4().hex[:8].upper()}"
    eve_prob = req.eve_probability if req.eve_probability is not None else (1.0 if req.eve_present else 0.0)

    bb84_res = run_bb84_experiment(
        num_qubits=req.num_qubits,
        eve_probability=eve_prob,
        channel_noise=req.channel_noise,
        seed=req.seed,
        use_qiskit=req.use_qiskit,
        qber_threshold=QBER_ABORT_THRESHOLD,
        session_id=session_id,
    )

    ai_eval = evaluate_threat(
        bb84_res["qber_percent"],
        bb84_res["errors"],
        bb84_res["noise_events"],
        eve_prob,
        QBER_ABORT_THRESHOLD,
    )

    old_fp = (
        hashlib.sha3_256(bb84_res["final_key_hex"].encode()).hexdigest()[:16].upper()
        if bb84_res["final_key_hex"]
        else "ABORTED_KEY"
    )
    new_fp = old_fp
    key_rotated = False
    notification = None
    ciphertext = None
    nonce = None
    decrypted = None
    pqc_info = kem_encapsulate_and_decapsulate()
    sig_info = sign_message(req.message)
    status_label = "SECURE"

    if bb84_res["aborted"]:
        status_label = "BREACH_DETECTED"
        notification = {
            "level": "CRITICAL",
            "title": "SOC ALERT: QBER Threshold Exceeded!",
            "body": f"QBER hit {bb84_res['qber_percent']}% (limit {QBER_ABORT_THRESHOLD}%). Key revoked.",
        }
        if req.auto_rotate:
            rotated = run_bb84_experiment(
                num_qubits=req.num_qubits,
                eve_probability=0.0,
                channel_noise=req.channel_noise,
                use_qiskit=req.use_qiskit,
                qber_threshold=QBER_ABORT_THRESHOLD,
                session_id=f"{session_id}-ROT",
            )
            if not rotated["aborted"] and rotated["final_key_hex"]:
                hybrid_key, new_fp = derive_hybrid_key(
                    rotated["final_key_hex"],
                    pqc_info["shared_secret"],
                    f"{session_id}-ROT",
                    f"qber={rotated['qber_percent']}",
                )
                ciphertext, nonce = encrypt_aes_gcm(hybrid_key, req.message, aad=session_id)
                decrypted = decrypt_aes_gcm(hybrid_key, ciphertext, nonce, aad=session_id)
                key_rotated = True
                status_label = "ROTATED_AND_SECURED"
                notification["body"] += f" Auto-rotated to new hybrid key {new_fp}."
    else:
        hybrid_key, new_fp = derive_hybrid_key(
            bb84_res["final_key_hex"],
            pqc_info["shared_secret"],
            session_id,
            f"qber={bb84_res['qber_percent']}",
        )
        ciphertext, nonce = encrypt_aes_gcm(hybrid_key, req.message, aad=session_id)
        decrypted = decrypt_aes_gcm(hybrid_key, ciphertext, nonce, aad=session_id)

    append_record(
        session_id=session_id,
        ciphertext_b64=ciphertext,
        nonce_b64=nonce,
        num_qubits=req.num_qubits,
        eve_probability=eve_prob,
        channel_noise=req.channel_noise,
        qber_percent=bb84_res["qber_percent"],
        ai_risk_score=ai_eval["score"],
        ai_verdict=ai_eval["verdict"],
        status=status_label,
        key_rotated=key_rotated,
        old_fingerprint=old_fp,
        new_fingerprint=new_fp,
        pqc_algorithm=pqc_info["algorithm"],
        signature_preview=sig_info["signature_b64"][:24],
    )

    history = fetch_vault(25)
    return {
        "session_id": session_id,
        "timestamp": history[0]["timestamp"] if history else "",
        "bb84": bb84_res,
        "pqc": {"algorithm": pqc_info["algorithm"], "native_pqc": pqc_info["native_pqc"]},
        "signature": sig_info,
        "ai": ai_eval,
        "notification": notification,
        "key_rotated": key_rotated,
        "old_fingerprint": old_fp,
        "new_fingerprint": new_fp,
        "ciphertext": ciphertext,
        "decrypted_message": decrypted,
        "status": status_label,
        "history": history,
        "chart_history": list(reversed(history[:12])),
    }


@app.get("/api/history")
async def get_history():
    rows = fetch_vault(100)
    return {"total": len(rows), "records": rows}


@app.get("/api/vault/verify")
async def verify_vault():
    return verify_hash_chain()


@app.post("/api/benchmark")
async def benchmark(req: BenchmarkRequest):
    return run_benchmark(req.trials, req.num_qubits, req.channel_noise)


@app.get("/api/dataset/csv")
async def export_csv():
    rows = fetch_vault(500)
    output = io.StringIO()
    fields = [
        "id", "session_id", "timestamp", "num_qubits", "eve_probability",
        "channel_noise", "qber_percent", "ai_risk_score", "status",
        "key_rotated", "old_fingerprint", "new_fingerprint", "pqc_algorithm", "row_hash",
    ]
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=quantumshield_audit_chain.csv"},
    )