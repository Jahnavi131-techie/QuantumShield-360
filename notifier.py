import os
import smtplib
from pathlib import Path
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime


def _load_env_file():
    """Loads key=value pairs from .env without requiring python-dotenv."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def get_smtp_status() -> dict:
    _load_env_file()
    sender = os.environ.get("GMAIL_SENDER", "").strip()
    pwd = os.environ.get("GMAIL_APP_PASSWORD", "").strip()
    return {
        "configured": bool(sender and pwd),
        "sender_masked": (sender[:3] + "***@" + sender.split("@")[1]) if "@" in sender else None,
    }


def send_gmail_notification(
    recipient_email: str,
    recipient_name: str,
    sender_name: str,
    tx_type: str,
    amount_inr: float,
    message_text: str,
    session_id: str,
    status: str,
    qber_percent: float,
    key_fingerprint: str,
    key_rotated: bool,
) -> dict:
    """Sends a rich HTML receipt/alert to a real Gmail address via Gmail SMTP SSL."""
    _load_env_file()
    gmail_sender = os.environ.get("GMAIL_SENDER", "").strip()
    gmail_app_password = os.environ.get("GMAIL_APP_PASSWORD", "").strip().replace(" ", "")

    if not recipient_email or "@" not in recipient_email:
        return {"sent": False, "mode": "SKIPPED", "detail": "No valid recipient email provided."}

    if not gmail_sender or not gmail_app_password:
        return {
            "sent": False,
            "mode": "UNCONFIGURED",
            "detail": "Add GMAIL_SENDER and GMAIL_APP_PASSWORD to .env to enable real Gmail delivery.",
        }

    now_str = datetime.now().strftime("%d %b %Y, %I:%M %p IST")
    is_payment = tx_type.upper() == "TRANSFER"
    is_breach = status == "BREACH_DETECTED"

    if is_breach:
        subject = f"[SECURITY ALERT] QuantumShield 360 blocked an intercepted transmission ({session_id})"
        accent = "#ff2e63"
        headline = "Quantum Intrusion Blocked"
        summary = f"An eavesdropping anomaly (QBER {qber_percent}%) was detected and the session was halted before transmission."
    elif is_payment:
        subject = f"Payment Successful: ₹{amount_inr:,.2f} from {sender_name} | QuantumShield 360"
        accent = "#00e5a0"
        headline = f"₹{amount_inr:,.2f} Received Successfully"
        summary = f"{sender_name} sent a quantum-secured payment to {recipient_name or recipient_email}."
    else:
        subject = f"New Quantum-Secured Message from {sender_name} | QuantumShield 360"
        accent = "#f5c542"
        headline = "Quantum-Secured Message Delivered"
        summary = f"You received an AES-256-GCM + BB84 protected message from {sender_name}."

    rotation_note = (
        "Auto-rotated to a fresh hybrid key after optical anomaly."
        if key_rotated
        else "Verified clean optical BB84 + PQC hybrid channel."
    )

    html_body = f"""
    <div style="background:#070712;color:#f5f2eb;font-family:'Segoe UI',Arial,sans-serif;padding:28px;border-radius:16px;max-width:580px;margin:auto;border:1px solid #d4af37;">
      <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #26263a;padding-bottom:14px;">
        <span style="font-size:20px;font-weight:800;color:#f5c542;letter-spacing:1px;">QUANTUMSHIELD 360</span>
        <span style="font-size:11px;padding:4px 10px;border-radius:99px;background:#161628;color:{accent};border:1px solid {accent};">{status}</span>
      </div>
      <h2 style="color:{accent};margin:20px 0 8px 0;">{headline}</h2>
      <p style="color:#c8c8d8;font-size:14px;line-height:1.5;margin:0 0 18px 0;">{summary}</p>
      <div style="background:#111122;border:1px solid #2a2a42;border-radius:12px;padding:16px;font-size:13px;line-height:1.8;">
        <div><strong style="color:#f5c542;">Transaction / Session ID:</strong> <span style="font-family:monospace;">{session_id}</span></div>
        <div><strong style="color:#f5c542;">Sender:</strong> {sender_name}</div>
        <div><strong style="color:#f5c542;">Recipient:</strong> {recipient_name or recipient_email}</div>
        {"<div><strong style='color:#f5c542;'>Amount:</strong> <span style='color:#00e5a0;font-weight:700;'>₹" + f"{amount_inr:,.2f}" + "</span></div>" if is_payment else ""}
        <div><strong style="color:#f5c542;">Payload / Note:</strong> {message_text}</div>
        <div><strong style="color:#f5c542;">Optical QBER:</strong> {qber_percent}% &nbsp;|&nbsp; <strong style="color:#f5c542;">Key FP:</strong> <span style="font-family:monospace;">{key_fingerprint}</span></div>
        <div><strong style="color:#f5c542;">Security Check:</strong> {rotation_note}</div>
        <div><strong style="color:#f5c542;">Timestamp:</strong> {now_str}</div>
      </div>
      <p style="color:#7e7e98;font-size:11px;margin-top:18px;text-align:center;">
        Protected by QuantumShield 360 Hybrid BB84 + NIST PQC Architecture • Tamper-Evident Audit Receipt
      </p>
    </div>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"QuantumShield 360 <{gmail_sender}>"
    msg["To"] = recipient_email
    msg.attach(MIMEText(f"{headline}\n{summary}\nSession: {session_id}\nPayload: {message_text}\nKey FP: {key_fingerprint}", "plain"))
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=12) as server:
            server.login(gmail_sender, gmail_app_password)
            server.sendmail(gmail_sender, [recipient_email], msg.as_string())
        return {
            "sent": True,
            "mode": "GMAIL_SMTP",
            "to": recipient_email,
            "detail": f"Real Gmail notification delivered to {recipient_email}",
        }
    except Exception as exc:
        return {
            "sent": False,
            "mode": "SMTP_ERROR",
            "to": recipient_email,
            "detail": f"Gmail SMTP error: {exc}",
        }