"""TOTP two-factor authentication utilities for Blockchain EHR.

Compatible with Google Authenticator, Microsoft Authenticator, and other
RFC 6238 TOTP applications. TOTP secrets are encrypted via modules.security
(AES-256-GCM) before persistence and must never be logged in plaintext.
"""

from __future__ import annotations

import base64
import io
import time
from datetime import datetime

import pyotp
import qrcode

from modules.security import decrypt_file, encrypt_file

ISSUER_NAME = "Blockchain EHR"
MANDATORY_2FA_ROLES = frozenset({"doctor", "auditor", "admin"})
DEFAULT_VALID_WINDOW = 1
TOTP_INTERVAL_SECONDS = 30
MAX_OTP_ATTEMPTS = 5
OTP_LOCKOUT_SECONDS = 180


def is_2fa_mandatory(role: str | None) -> bool:
    """Return True if the given user role requires mandatory 2FA."""
    if not isinstance(role, str):
        return False
    return role.strip().lower() in MANDATORY_2FA_ROLES


def generate_totp_secret() -> str:
    """Generate a new cryptographically random Base32 TOTP secret."""
    return pyotp.random_base32()


def generate_provisioning_uri(
    secret: str,
    username: str,
    issuer_name: str = ISSUER_NAME,
) -> str:
    """Build an otpauth:// provisioning URI for authenticator apps."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("TOTP secret must be a non-empty string.")
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username must be a non-empty string.")

    totp = pyotp.TOTP(secret.strip())
    return totp.provisioning_uri(
        name=username.strip(),
        issuer_name=issuer_name,
    )


def generate_qr_code(provisioning_uri: str) -> bytes:
    """Render a provisioning URI into PNG image bytes."""
    if not isinstance(provisioning_uri, str) or not provisioning_uri.strip():
        raise ValueError("Provisioning URI must be a non-empty string.")

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()


def normalize_otp_code(otp_code: str | None) -> str:
    """Normalize a 6-digit OTP input by removing surrounding/inner spaces."""
    if not isinstance(otp_code, str):
        return ""
    return "".join(otp_code.split())


def is_valid_otp_format(otp_code: str | None) -> bool:
    """Return True if the normalized OTP is strictly 6 ASCII digits."""
    normalized = normalize_otp_code(otp_code)
    return len(normalized) == 6 and normalized.isascii() and normalized.isdigit()


def find_matching_timestep(
    secret: str,
    otp_code: str | None,
    valid_window: int = DEFAULT_VALID_WINDOW,
    for_time: float | None = None,
) -> int | None:
    """Verify a 6-digit OTP and return the matched TOTP time step, or None."""
    if not isinstance(secret, str) or not secret.strip():
        return None
    if valid_window < 0:
        raise ValueError("valid_window must be non-negative.")

    code = normalize_otp_code(otp_code)
    if not is_valid_otp_format(code):
        return None

    totp = pyotp.TOTP(secret.strip())
    check_time = time.time() if for_time is None else float(for_time)
    base_step = int(check_time // TOTP_INTERVAL_SECONDS)

    # Check exact step first, then offsets within the allowed window.
    offsets = [0]
    for delta in range(1, valid_window + 1):
        offsets.extend((-delta, delta))

    for offset in offsets:
        step = base_step + offset
        if step < 0:
            continue
        candidate_time = step * TOTP_INTERVAL_SECONDS
        if totp.verify(code, for_time=candidate_time, valid_window=0):
            return step

    return None


def verify_totp_code(
    secret: str,
    otp_code: str | None,
    valid_window: int = DEFAULT_VALID_WINDOW,
    for_time: float | None = None,
) -> bool:
    """Verify a 6-digit TOTP code with configurable clock-skew window."""
    return (
        find_matching_timestep(
            secret,
            otp_code,
            valid_window=valid_window,
            for_time=for_time,
        )
        is not None
    )


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a plaintext Base32 TOTP secret using AES-256-GCM."""
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("TOTP secret must be a non-empty string.")
    encrypted_bytes = encrypt_file(secret.strip().encode("utf-8"))
    return base64.b64encode(encrypted_bytes).decode("ascii")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    """Decrypt a stored AES-256-GCM encrypted TOTP secret."""
    if not isinstance(encrypted_secret, str) or not encrypted_secret.strip():
        raise ValueError("Encrypted TOTP secret must be a non-empty string.")
    try:
        raw = base64.b64decode(encrypted_secret.strip().encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Encrypted TOTP secret is not valid base64.") from exc
    return decrypt_file(raw).decode("utf-8")


def is_lockout_active(
    locked_until: str | None,
    now: datetime | None = None,
) -> tuple[bool, int]:
    """Check whether an OTP lockout timestamp is still active.

    Returns:
        tuple[bool, int]: ``(is_locked, remaining_seconds)``
    """
    if not locked_until:
        return False, 0

    try:
        expiry = datetime.fromisoformat(locked_until)
    except ValueError:
        return False, 0

    current = datetime.now() if now is None else now
    remaining = int((expiry - current).total_seconds())
    if remaining > 0:
        return True, remaining
    return False, 0
