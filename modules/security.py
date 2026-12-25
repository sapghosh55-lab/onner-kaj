import hashlib
import ipaddress
import os
import secrets
import socket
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


PROXY_FORWARD_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "cf-connecting-ip",
        "true-client-ip",
        "x-client-ip",
    }
)


def is_local_host_ip(ip_str: str) -> bool:
    """Return True if ``ip_str`` is loopback or bound to a local interface on this Host."""
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False

    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_unspecified or ip.is_multicast:
        return False
    if ip.is_loopback:
        return True

    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((str(ip), 0))
            return True
        except OSError:
            return False


def is_browser_on_host_computer() -> tuple[bool, str, str | None]:
    """Verify on the server that the current Streamlit browser session is on the Host itself.

    Uses Streamlit's unforgeable WebSocket TCP peer ``client_context.remote_ip``
    (not spoofable HTTP Host/Origin headers) and refuses if proxy forwarding
    headers are present or if the peer IP cannot be verified.
    """
    try:
        from streamlit import runtime
        from streamlit.runtime.context import _get_client_context
        from streamlit.runtime.scriptrunner_utils.script_run_context import get_script_run_ctx

        if not runtime.exists():
            return False, "Streamlit runtime is not active.", None
        if get_script_run_ctx() is None:
            return False, "No active browser session context.", None

        client_context = _get_client_context()
        if client_context is None:
            return False, "Browser connection context is unavailable.", None

        headers = getattr(client_context, "headers", None)
        if headers is not None:
            try:
                header_items = headers.items() if hasattr(headers, "items") else []
                for hk, hv in header_items:
                    if str(hk).strip().lower() in PROXY_FORWARD_HEADERS and str(hv).strip():
                        return (
                            False,
                            "Proxy forwarding headers detected; cannot confirm browser is on the Host computer.",
                            None,
                        )
            except Exception:
                return False, "Unable to inspect connection headers.", None

        remote_ip = getattr(client_context, "remote_ip", None)
        if not isinstance(remote_ip, str) or not remote_ip.strip():
            return False, "Client network address is unavailable.", None

        clean_ip = remote_ip.strip()
        ip = ipaddress.ip_address(clean_ip)
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped

        if ip.is_unspecified or ip.is_multicast:
            return False, "Invalid client network address.", str(ip)

        if ip.is_loopback:
            return True, "Verified loopback connection on Host computer.", str(ip)

        if is_local_host_ip(str(ip)):
            return True, "Verified connection from the Host computer's own network address.", str(ip)

        return False, "Browser is connecting from another computer.", str(ip)
    except Exception:
        return False, "Cannot verify that the browser is running on the Host computer.", None
