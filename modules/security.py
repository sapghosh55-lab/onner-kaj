import hashlib
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROOT = Path(__file__).resolve().parent.parent
KEY_PATH = ROOT / "database" / "encryption.key"
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
VALID_ROLES = frozenset({"patient", "doctor", "auditor", "admin"})


def _is_valid_id(value) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def normalize_role(role) -> str | None:
    if not isinstance(role, str):
        return None
    normalized = role.strip().lower()
    if normalized in VALID_ROLES:
        return normalized
    return None


def validate_active_session(user) -> tuple[bool, str]:
    """Validate that a session represents a single authenticated user and role."""
    if not isinstance(user, dict):
        return False, "Authentication required: no active user session"

    if user.get("authenticated") is False or user.get("active") is False:
        return False, "Authentication required: session is inactive"

    if not _is_valid_id(user.get("id")):
        return False, "Invalid session: missing or invalid user identity"

    active_role = normalize_role(user.get("role"))
    if active_role is None:
        return False, "Invalid session: missing or unknown role"

    if "active_role" in user:
        declared_active = normalize_role(user.get("active_role"))
        if declared_active != active_role:
            return False, "Cross-role session conflict detected"

    if "roles" in user:
        roles = user.get("roles")
        if not isinstance(roles, (list, tuple, set, frozenset)):
            return False, "Invalid session: malformed roles attribute"
        normalized_roles = {normalize_role(r) for r in roles}
        if None in normalized_roles or normalized_roles != {active_role}:
            return False, "Cross-role session conflict: only one active role is allowed"

    return True, "Active session valid"


def require_role(user, allowed_roles, requested_role=None) -> tuple[bool, str]:
    """Verify the active session matches an allowed role and reject cross-role access."""
    valid, reason = validate_active_session(user)
    if not valid:
        return False, reason

    active_role = normalize_role(user.get("role"))

    if isinstance(allowed_roles, str):
        role_items = [allowed_roles]
    else:
        try:
            role_items = list(allowed_roles)
        except TypeError:
            return False, "Invalid allowed roles configuration"

    normalized_allowed = {
        norm for r in role_items if (norm := normalize_role(r)) is not None
    }
    if not normalized_allowed:
        return False, "No valid required roles configured"

    if requested_role is not None:
        norm_requested = normalize_role(requested_role)
        if norm_requested is None:
            return False, "Invalid requested role"
        if norm_requested != active_role:
            return (
                False,
                f"Cross-role access denied: active role '{active_role}' "
                f"cannot perform '{norm_requested}' action",
            )

    if active_role not in normalized_allowed:
        return (
            False,
            f"Role mismatch: active role '{active_role}' is not permitted for this action",
        )

    return True, "Role authorized"


def prevent_role_switch(active_user, target_role, target_user_id=None) -> tuple[bool, str]:
    """Reject attempts to switch roles or accounts while a session is already active."""
    if active_user is None:
        return True, "No active session; login allowed"

    valid, reason = validate_active_session(active_user)
    if not valid:
        return False, f"Active session is invalid ({reason}); log out before logging in"

    norm_target = normalize_role(target_role)
    if norm_target is None:
        return False, "Invalid target role"

    active_role = normalize_role(active_user.get("role"))
    if norm_target != active_role:
        return (
            False,
            f"Role switch denied: already logged in as '{active_role}'; "
            f"log out before signing in as '{norm_target}'",
        )

    if target_user_id is not None and active_user.get("id") != target_user_id:
        return (
            False,
            "Account switch denied: log out before signing in as another user",
        )

    return True, "Active session matches requested role"


def get_key() -> bytes:
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    try:
        key = KEY_PATH.read_bytes()
    except FileNotFoundError:
        key = secrets.token_bytes(KEY_SIZE)
        try:
            file_descriptor = os.open(
                str(KEY_PATH),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError:
            key = KEY_PATH.read_bytes()
        else:
            try:
                with os.fdopen(file_descriptor, "wb") as key_file:
                    key_file.write(key)
                    key_file.flush()
                    os.fsync(key_file.fileno())
            except OSError:
                KEY_PATH.unlink(missing_ok=True)
                raise

    if len(key) != KEY_SIZE:
        raise ValueError("The persisted encryption key is invalid.")

    return key


def encrypt_file(data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Data to encrypt must be bytes-like.")

    nonce = secrets.token_bytes(NONCE_SIZE)
    encrypted = AESGCM(get_key()).encrypt(nonce, bytes(data), None)
    return nonce + encrypted


def decrypt_file(data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Encrypted data must be bytes-like.")

    encrypted_data = bytes(data)
    if len(encrypted_data) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Encrypted data is truncated or invalid.")

    nonce = encrypted_data[:NONCE_SIZE]
    ciphertext = encrypted_data[NONCE_SIZE:]

    try:
        return AESGCM(get_key()).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Encrypted data failed authentication.") from None


def calculate_hash(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Data to hash must be bytes-like.")

    return hashlib.sha256(data).hexdigest()
