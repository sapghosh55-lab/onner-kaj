from datetime import datetime


def check_access(role, requester_id, patient_id, approved=False):
    """Return (allowed, reason) for a request to view medical record contents."""
    if (
        not isinstance(role, str)
        or not role.strip()
        or requester_id is None
        or patient_id is None
        or (isinstance(requester_id, str) and not requester_id.strip())
        or (isinstance(patient_id, str) and not patient_id.strip())
    ):
        return False, "Invalid role or identity"

    normalized_role = role.strip().lower()

    if normalized_role == "patient":
        if requester_id == patient_id:
            return True, "Patients may access their own records"
        return False, "Patients may only access their own records"

    if normalized_role == "doctor":
        if approved is True:
            return True, "Access granted after patient approval"
        return False, "Explicit patient approval is required"

    if normalized_role == "auditor":
        return False, "Auditors may view audit information, not medical records"

    if normalized_role == "admin":
        return False, "Administrators may view system metadata, not medical records"

    return False, "Unknown role; access denied"


def evaluate_access(user, record, permission, context=None):
    """Compatibility adapter returning the app's established decision dictionary."""
    if not isinstance(user, dict) or not isinstance(record, dict):
        allowed, reason = False, "Invalid user or record"
    else:
        if context is None:
            context = {}
        if not isinstance(context, dict):
            allowed, reason = False, "Invalid access context"
        elif context.get("purpose", "treatment") not in {
            "treatment",
            "diagnosis",
            "emergency",
        }:
            allowed, reason = False, "Invalid access purpose"
        else:
            role = user.get("role")
            patient_id = record.get("patient_id")
            is_approved = (
                isinstance(permission, dict)
                and permission.get("status") == "approved"
            )
            allowed, reason = check_access(
                role,
                user.get("id"),
                patient_id,
                approved=is_approved,
            )

            if allowed and isinstance(role, str) and role.strip().lower() == "doctor":
                if permission.get("doctor_id") != user.get("id"):
                    allowed, reason = False, "Permission does not belong to this doctor"
                elif permission.get("record_id") != record.get("id"):
                    allowed, reason = False, "Permission is for a different record"
                elif permission.get("patient_id") != patient_id:
                    allowed, reason = False, "Patient identity mismatch"

    return {
        "allowed": allowed,
        "reason": reason,
        "timestamp": datetime.now().isoformat(),
        "policy": "CADAC",
    }
