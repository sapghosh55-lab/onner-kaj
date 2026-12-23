import math


_LARGE_FILE_REVIEW_KB = 10 * 1024


def _trust_result(score, access_recommended, reasons):
    if score >= 80:
        level = "HIGH"
    elif score >= 50:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "trust_score": score,
        "trust_level": level,
        "access_recommended": access_recommended,
        "reasons": reasons,
    }


def _nonnegative_count(value, name):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a non-negative integer.")
    return max(0, value)


def calculate_trust(
    identity_verified=False,
    permission_verified=False,
    integrity_verified=False,
    reliability=1.0,
    *,
    verified=None,
    successful_accesses=None,
    denied_attempts=None,
    suspicious_activity=None,
):
    legacy_call = verified is not None or any(
        value is not None
        for value in (successful_accesses, denied_attempts, suspicious_activity)
    )

    if legacy_call:
        score = 50
        reasons = []
        is_verified = verified if verified is not None else identity_verified
        if is_verified is True:
            score += 25
            reasons.append("Identity is verified (+25)")
        else:
            reasons.append("Identity is not verified")

        successful = _nonnegative_count(
            0 if successful_accesses is None else successful_accesses,
            "successful_accesses",
        )
        denied = _nonnegative_count(
            0 if denied_attempts is None else denied_attempts,
            "denied_attempts",
        )
        suspicious = _nonnegative_count(
            0 if suspicious_activity is None else suspicious_activity,
            "suspicious_activity",
        )

        score += min(successful * 2, 15)
        score -= min(denied * 5, 20)
        score -= min(suspicious * 10, 30)

        if successful:
            reasons.append("Successful access history increases trust")
        if denied:
            reasons.append("Denied attempts reduce trust")
        if suspicious:
            reasons.append("Suspicious activity reduces trust")
        if not (successful or denied or suspicious):
            reasons.append("No access-history adjustment")

        score = max(0, min(100, score))
        return _trust_result(score, score >= 50, reasons)

    if isinstance(reliability, bool) or not isinstance(reliability, (int, float)):
        raise ValueError("reliability must be a number between 0 and 1.")
    reliability = float(reliability)
    if not math.isfinite(reliability):
        raise ValueError("reliability must be finite.")
    reliability = max(0.0, min(1.0, reliability))

    weights = (
        (identity_verified is True, 25, "Identity"),
        (permission_verified is True, 35, "Permission"),
        (integrity_verified is True, 30, "Integrity"),
    )
    score = 0
    reasons = []
    for verified_flag, weight, label in weights:
        if verified_flag:
            score += weight
            reasons.append(f"{label} verified (+{weight})")
        else:
            reasons.append(f"{label} not verified (+0)")

    reliability_points = round(reliability * 10)
    score += reliability_points
    reasons.append(f"Reliability contributes {reliability_points}/10 points")

    all_checks_passed = (
        identity_verified is True
        and permission_verified is True
        and integrity_verified is True
    )
    return _trust_result(
        score,
        all_checks_passed and score >= 50,
        reasons,
    )


def storage_decision(trust_score, urgency, file_size_kb):
    if (
        isinstance(trust_score, bool)
        or not isinstance(trust_score, (int, float))
        or not math.isfinite(float(trust_score))
        or not 0 <= trust_score <= 100
    ):
        raise ValueError("trust_score must be between 0 and 100.")
    if (
        isinstance(file_size_kb, bool)
        or not isinstance(file_size_kb, (int, float))
        or not math.isfinite(float(file_size_kb))
        or file_size_kb < 0
    ):
        raise ValueError("file_size_kb must be a non-negative number.")
    if not isinstance(urgency, str):
        raise ValueError("urgency must be low, normal, high, or emergency.")

    urgency_level = urgency.strip().lower()
    thresholds = {
        "low": 70,
        "normal": 70,
        "high": 60,
        "urgent": 60,
        "emergency": 50,
    }
    if urgency_level not in thresholds:
        raise ValueError("urgency must be low, normal, high, urgent, or emergency.")

    if file_size_kb > _LARGE_FILE_REVIEW_KB:
        decision = "review"
        reason = "Files larger than 10 MB require manual storage review."
    elif trust_score < 50:
        decision = "deny"
        reason = "Trust score is below the minimum storage threshold of 50."
    elif trust_score < thresholds[urgency_level]:
        decision = "review"
        reason = (
            f"Trust score is below the {urgency_level} storage threshold "
            f"of {thresholds[urgency_level]}."
        )
    else:
        decision = "approve"
        reason = (
            f"Trust score meets the {urgency_level} threshold and file size "
            "is within the automatic-review limit."
        )

    return {
        "decision": decision,
        "approved": decision == "approve",
        "reason": reason,
        "trust_score": trust_score,
        "urgency": urgency_level,
        "file_size_kb": file_size_kb,
    }


def assess_doctor(doctor, history=None):
    history = history or {}

    return calculate_trust(
        verified=doctor.get("verified", False),
        successful_accesses=history.get("successful", 0),
        denied_attempts=history.get("denied", 0),
        suspicious_activity=history.get("suspicious", 0),
    )


def compute_hybrid_trust(
    telemetry,
    *,
    zkp_verified=False,
    purpose="treatment",
    resource_availability=1.0,
    integrity_verified=True,
):
    """Compute Flowchart Step 4 Hybrid Trust from Direct, Indirect, Context, and Resource inputs."""
    telemetry = telemetry or {}
    reasons = []

    # 1. Direct Trust (authentication strength + ZKP - recent failures)
    direct = 0.40  # Password verified in active session
    if telemetry.get("totp_enabled") and telemetry.get("totp_enrolled"):
        direct += 0.35
        reasons.append("Direct trust: TOTP 2FA active (+0.35)")
    else:
        reasons.append("Direct trust: TOTP 2FA optional/inactive (+0.00)")

    if zkp_verified:
        direct += 0.25
        reasons.append("Direct trust: Schnorr ZKP identity verified (+0.25)")

    failed_auth = int(telemetry.get("password_failed_attempts", 0)) + int(
        telemetry.get("otp_failed_attempts", 0)
    )
    if failed_auth > 0:
        penalty = min(0.45, failed_auth * 0.10)
        direct = max(0.0, direct - penalty)
        reasons.append(f"Direct trust penalty: {failed_auth} recent auth failure(s) (-{penalty:.2f})")
    direct = max(0.0, min(1.0, direct))

    # 2. Feedback Matrix / Indirect Trust (peer/patient approvals vs denials/revocations/emergencies)
    approved = int(telemetry.get("approved_permissions", 0))
    denied = int(telemetry.get("denied_permissions", 0))
    revoked = int(telemetry.get("revoked_permissions", 0))
    emergencies = int(telemetry.get("emergency_accesses", 0))
    denied_audit = int(telemetry.get("denied_audit_events", 0))

    total_feedback = approved + denied + revoked
    if total_feedback > 0:
        indirect = (approved + 0.5) / (total_feedback + 1.0)
    else:
        indirect = 0.70  # Neutral baseline for new nodes with no adverse feedback

    if revoked > 0 or denied_audit > 0:
        indirect = max(0.0, indirect - min(0.35, revoked * 0.08 + denied_audit * 0.04))
    if emergencies > 1:
        indirect = max(0.0, indirect - min(0.25, (emergencies - 1) * 0.08))
    if not integrity_verified:
        indirect = max(0.0, indirect - 0.40)
        reasons.append("Indirect trust penalty: File integrity check failed")
    indirect = max(0.0, min(1.0, indirect))

    # 3. Context Recognition & Weight Matrix
    clean_purpose = (purpose or "treatment").strip().lower()
    purpose_weights = {"treatment": 1.0, "diagnosis": 0.95, "emergency": 0.75}
    context_score = purpose_weights.get(clean_purpose, 0.50)
    if clean_purpose == "emergency":
        reasons.append("Context weight: Emergency break-glass reduces contextual confidence (0.75)")

    # 4. Node Resource Availability
    avail = max(0.0, min(1.0, float(resource_availability)))

    # Weighted Hybrid Trust Score (0-100)
    hybrid_ratio = (
        0.40 * direct
        + 0.35 * indirect
        + 0.15 * context_score
        + 0.10 * avail
    )
    hybrid_score = round(max(0.0, min(100.0, hybrid_ratio * 100.0)), 2)

    if hybrid_score >= 80:
        level = "HIGH"
    elif hybrid_score >= 55:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "direct_trust": round(direct, 3),
        "indirect_trust": round(indirect, 3),
        "context_score": round(context_score, 3),
        "resource_availability": round(avail, 3),
        "hybrid_trust_score": hybrid_score,
        "trust_level": level,
        "reasons": reasons,
    }
