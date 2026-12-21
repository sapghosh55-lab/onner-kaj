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
