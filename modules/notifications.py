"""External alert broadcasting outside the EHR app via SMTP Email and Twilio SMS.

Only sends high-level alert metadata (severity, category, record ID, timestamp)
— never medical file contents, encryption keys, or credentials.
When neither SMTP nor Twilio is configured in `.env`, this module stays inactive
and `get_external_alert_status()` reports that alerts are in-app only.
"""

from email.message import EmailMessage
import os
from pathlib import Path
import smtplib

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env", override=False)


def get_external_alert_status() -> dict:
    """Return honest configuration status for outside-app Email and SMS delivery."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_from = (os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER") or "").strip()
    email_configured = bool(smtp_host and smtp_from)

    twilio_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    twilio_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    twilio_from = os.environ.get("TWILIO_FROM_NUMBER", "").strip()
    sms_configured = bool(twilio_sid and twilio_token and twilio_from)

    enabled_channels = []
    if email_configured:
        enabled_channels.append("SMTP Email")
    if sms_configured:
        enabled_channels.append("Twilio SMS")

    backend = (
        " + ".join(enabled_channels)
        if enabled_channels
        else "In-App Alerts Only (Email/SMS not configured in .env)"
    )

    return {
        "email_configured": email_configured,
        "sms_configured": sms_configured,
        "any_configured": email_configured or sms_configured,
        "backend": backend,
    }


def send_email_alert(to_address: str, subject: str, body: str) -> tuple[bool, str]:
    """Send a single alert email via SMTP. Never logs credentials."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_port_raw = os.environ.get("SMTP_PORT", "587").strip() or "587"
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_password = os.environ.get("SMTP_PASSWORD", "").strip()
    smtp_from = (os.environ.get("SMTP_FROM") or smtp_user).strip()
    use_tls = os.environ.get("SMTP_USE_TLS", "true").strip().lower() != "false"

    if not smtp_host or not smtp_from:
        return False, "SMTP not configured"
    if not to_address or "@" not in to_address:
        return False, "Invalid recipient email"

    try:
        port = int(smtp_port_raw)
    except ValueError:
        port = 587

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = to_address
    msg.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, port, timeout=10) as server:
            if use_tls:
                server.starttls()
            if smtp_user and smtp_password:
                server.login(smtp_user, smtp_password)
            server.send_message(msg)
        return True, "Sent"
    except Exception as exc:
        return False, f"SMTP delivery failed ({type(exc).__name__})"


def send_sms_alert(to_number: str, body: str) -> tuple[bool, str]:
    """Send a single SMS alert via Twilio REST API. Never logs auth tokens."""
    account_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    from_number = os.environ.get("TWILIO_FROM_NUMBER", "").strip()

    if not (account_sid and auth_token and from_number):
        return False, "Twilio SMS not configured"
    clean_to = (to_number or "").strip()
    if not clean_to:
        return False, "Invalid recipient phone number"

    url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    try:
        resp = requests.post(
            url,
            auth=(account_sid, auth_token),
            data={
                "From": from_number,
                "To": clean_to,
                "Body": body[:1400],
            },
            timeout=10,
        )
        if 200 <= resp.status_code < 300:
            return True, "Sent"
        return False, f"Twilio HTTP {resp.status_code}"
    except Exception as exc:
        return False, f"SMS delivery failed ({type(exc).__name__})"


def dispatch_external_alerts(
    *,
    severity: str,
    category: str,
    message: str,
    email_recipients: list[str] | None = None,
    sms_recipients: list[str] | None = None,
) -> dict:
    """Broadcast configured external Email/SMS notifications for an alert."""
    status = get_external_alert_status()
    if not status["any_configured"]:
        return {
            "dispatched": False,
            "email_sent": 0,
            "sms_sent": 0,
            "errors": [],
            "status": status["backend"],
        }

    fallback_emails = [
        e.strip()
        for e in os.environ.get("ALERT_EMAIL_TO", "").split(",")
        if e.strip()
    ]
    fallback_phones = [
        p.strip()
        for p in os.environ.get("ALERT_SMS_TO", "").split(",")
        if p.strip()
    ]

    emails = list(dict.fromkeys([*(email_recipients or []), *fallback_emails]))
    phones = list(dict.fromkeys([*(sms_recipients or []), *fallback_phones]))

    clean_sev = (severity or "MEDIUM").strip().upper()
    clean_cat = (category or "SYSTEM").strip().upper()
    subject = f"[Blockchain EHR | {clean_sev}] {clean_cat}"
    body = (
        f"Blockchain EHR Security / Clinical Alert\n"
        f"Severity: {clean_sev}\n"
        f"Category: {clean_cat}\n"
        f"Details: {message}\n\n"
        f"Note: Medical file contents are never sent in external alerts. "
        f"Sign in to the EHR portal to inspect details and acknowledge."
    )

    email_sent = 0
    sms_sent = 0
    errors = []

    if status["email_configured"]:
        for addr in emails:
            ok, info = send_email_alert(addr, subject, body)
            if ok:
                email_sent += 1
            else:
                errors.append(f"email:{info}")

    if status["sms_configured"]:
        sms_text = f"[EHR {clean_sev}] {clean_cat}: {message}"
        for phone in phones:
            ok, info = send_sms_alert(phone, sms_text)
            if ok:
                sms_sent += 1
            else:
                errors.append(f"sms:{info}")

    return {
        "dispatched": (email_sent + sms_sent) > 0,
        "email_sent": email_sent,
        "sms_sent": sms_sent,
        "errors": errors,
        "status": status["backend"],
    }
