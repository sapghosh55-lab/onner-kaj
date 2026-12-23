from datetime import datetime

from modules.security import normalize_role, require_role, validate_active_session

ALLOWED_PURPOSES = frozenset({"treatment", "diagnosis", "emergency"})
PERMISSION_ACTIONS = frozenset({"approve", "deny", "revoke"})
RECORD_ACCESS_ROLES = frozenset({"patient", "doctor"})
DENIED_STATUS_REASONS = {
    "pending": "Access request is pending patient approval",
    "denied": "Access request was denied by the patient",
    "revoked": "Access permission has been revoked by the patient",
}


def _is_valid_id(value) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _validate_permission_status(permission, *, purpose="treatment") -> tuple[bool, str]:
    if not isinstance(permission, dict):
        return False, "No permission record found; access denied"

    raw_status = permission.get("status")
    if not isinstance(raw_status, str) or not raw_status.strip():
        return False, "Missing or invalid permission status; access denied"

    status = raw_status.strip().lower()
    is_emergency_grant = (
        purpose == "emergency"
        and permission.get("emergency_access") is True
        and status == "active"
    )
    if not is_emergency_grant:
        if status in DENIED_STATUS_REASONS:
            return False, DENIED_STATUS_REASONS[status]

        if status != "approved":
            return False, f"Permission status '{status}' does not grant access"

    expires_at = permission.get("expires_at")
    if expires_at is not None and str(expires_at).strip():
        try:
            expiry = datetime.fromisoformat(str(expires_at).strip())
        except ValueError:
            return False, "Invalid permission expiration timestamp; access denied"
        if expiry <= datetime.now():
            return False, "Access permission has expired"

    return True, "Emergency access granted" if is_emergency_grant else "Permission status is approved"


def check_access(role, requester_id, patient_id, approved=False, status=None, expires_at=None):
    """Return (allowed, reason) for a request to view medical record contents."""
    if not _is_valid_id(requester_id) or not _is_valid_id(patient_id):
        return False, "Invalid role or identity"

    normalized_role = normalize_role(role)
    if normalized_role is None:
        return False, "Unknown role; access denied"

    if normalized_role == "patient":
        if requester_id == patient_id:
            return True, "Patients may access their own records"
        return False, "Patients may only access their own records"

    if normalized_role == "doctor":
        if status is not None or expires_at is not None:
            status_ok, status_reason = _validate_permission_status(
                {"status": status or ("approved" if approved else ""), "expires_at": expires_at}
            )
            if not status_ok:
                return False, status_reason
        if approved is True:
            return True, "Access granted after patient approval"
        return False, "Explicit patient approval is required"

    if normalized_role == "auditor":
        return False, "Auditors may view audit information, not medical records"

    if normalized_role == "admin":
        return False, "Administrators may view system metadata, not medical records"

    return False, "Unknown role; access denied"


def authorize_permission_action(user, record, action, permission=None):
    """Allow only the owning patient to approve, deny, or revoke record permissions."""
    normalized_action = action.strip().lower() if isinstance(action, str) else None

    if normalized_action not in PERMISSION_ACTIONS:
        allowed, reason = False, "Invalid permission action"
    else:
        role_ok, role_reason = require_role(user, ("patient",))
        if not role_ok:
            allowed, reason = False, role_reason
        elif not isinstance(record, dict):
            allowed, reason = False, "Invalid record"
        elif not _is_valid_id(record.get("id")) or not _is_valid_id(
            record.get("patient_id")
        ):
            allowed, reason = False, "Invalid record identity"
        elif user.get("id") != record.get("patient_id"):
            allowed, reason = (
                False,
                "Only the owning patient may manage permissions for this record",
            )
        elif permission is not None:
            if not isinstance(permission, dict):
                allowed, reason = False, "Invalid permission record"
            elif permission.get("patient_id") != user.get("id"):
                allowed, reason = (
                    False,
                    "Permission does not belong to this patient",
                )
            elif permission.get("record_id") != record.get("id"):
                allowed, reason = (
                    False,
                    "Permission is for a different record",
                )
            else:
                allowed, reason = True, f"Owning patient authorized to {normalized_action}"
        else:
            allowed, reason = True, f"Owning patient authorized to {normalized_action}"

    return {
        "allowed": allowed,
        "reason": reason,
        "action": normalized_action,
        "timestamp": datetime.now().isoformat(),
        "policy": "CADAC",
    }


def evaluate_access(user, record, permission=None, context=None, required_role=None):
    """Compatibility adapter returning the app's established decision dictionary."""
    session_ok, session_reason = validate_active_session(user)
    if not session_ok:
        allowed, reason = False, session_reason
    elif not isinstance(record, dict):
        allowed, reason = False, "Invalid record"
    elif not _is_valid_id(record.get("id")) or not _is_valid_id(
        record.get("patient_id")
    ):
        allowed, reason = False, "Invalid record identity"
    else:
        if context is None:
            context = {}
        if not isinstance(context, dict):
            allowed, reason = False, "Invalid access context"
        elif context.get("purpose", "treatment") not in ALLOWED_PURPOSES:
            allowed, reason = False, "Invalid access purpose"
        else:
            requested_role = required_role
            if requested_role is None:
                requested_role = context.get("requested_role")

            role_ok, role_reason = require_role(
                user,
                RECORD_ACCESS_ROLES,
                requested_role=requested_role,
            )
            if not role_ok:
                allowed, reason = False, role_reason
            else:
                role = normalize_role(user.get("role"))
                patient_id = record.get("patient_id")

                if role == "patient":
                    allowed, reason = check_access(
                        role,
                        user.get("id"),
                        patient_id,
                    )
                else:
                    purpose = context.get("purpose", "treatment")
                    status_ok, status_reason = _validate_permission_status(
                        permission, purpose=purpose
                    )
                    if not status_ok:
                        allowed, reason = False, status_reason
                    elif permission.get("doctor_id") != user.get("id"):
                        allowed, reason = (
                            False,
                            "Permission does not belong to this doctor",
                        )
                    elif permission.get("record_id") != record.get("id"):
                        allowed, reason = (
                            False,
                            "Permission is for a different record",
                        )
                    elif permission.get("patient_id") != patient_id:
                        allowed, reason = False, "Patient identity mismatch"
                    elif purpose == "emergency" and permission.get("emergency_access") is True:
                        allowed, reason = True, "Emergency break-glass access authorized"
                    else:
                        allowed, reason = check_access(
                            role,
                            user.get("id"),
                            patient_id,
                            approved=True,
                            status=permission.get("status"),
                            expires_at=permission.get("expires_at"),
                        )

    return {
        "allowed": allowed,
        "reason": reason,
        "timestamp": datetime.now().isoformat(),
        "policy": "CADAC",
    }
