"""AI access-risk prediction module using NumPy logistic regression.

Trained on documented synthetic research scenarios (not clinical production
data). Predicts risk probability [0.0, 1.0] and risk level (LOW/MEDIUM/HIGH)
from live node telemetry features.
"""

from __future__ import annotations

import numpy as np

MODEL_NOTE = (
    "Logistic regression risk scorer trained on synthetic research scenarios "
    "(for research evaluation, not real hospital attack logs)."
)

# Feature order:
# [failed_auth_ratio, denied_revoked_ratio, emergency_ratio, low_trust_gap, burst_rate]
_SYNTHETIC_X = np.array(
    [
        # Low-risk normal interactions
        [0.00, 0.00, 0.00, 0.05, 0.05],
        [0.00, 0.05, 0.00, 0.10, 0.10],
        [0.05, 0.00, 0.00, 0.12, 0.15],
        [0.02, 0.10, 0.00, 0.15, 0.20],
        [0.00, 0.10, 0.10, 0.20, 0.15],
        [0.05, 0.08, 0.05, 0.18, 0.25],
        [0.00, 0.00, 0.20, 0.22, 0.10],
        [0.08, 0.12, 0.00, 0.25, 0.20],
        [0.10, 0.15, 0.05, 0.28, 0.30],
        [0.05, 0.20, 0.10, 0.30, 0.25],
        # High-risk anomalous / abusive interactions
        [0.60, 0.40, 0.00, 0.55, 0.65],
        [0.80, 0.30, 0.10, 0.65, 0.80],
        [0.20, 0.75, 0.20, 0.60, 0.70],
        [0.15, 0.40, 0.80, 0.58, 0.60],
        [0.90, 0.80, 0.50, 0.85, 0.90],
        [0.50, 0.60, 0.40, 0.70, 0.75],
        [0.70, 0.20, 0.60, 0.68, 0.85],
        [0.45, 0.70, 0.30, 0.62, 0.55],
        [0.35, 0.55, 0.70, 0.65, 0.60],
        [0.85, 0.65, 0.25, 0.78, 0.88],
    ],
    dtype=float,
)
_SYNTHETIC_Y = np.array([0] * 10 + [1] * 10, dtype=float)


def _fit_logistic_weights(x: np.ndarray, y: np.ndarray, steps: int = 800, lr: float = 0.5):
    weights = np.zeros(x.shape[1], dtype=float)
    bias = 0.0
    n = float(len(y))
    for _ in range(steps):
        logits = x @ weights + bias
        preds = 1.0 / (1.0 + np.exp(-np.clip(logits, -30.0, 30.0)))
        err = preds - y
        weights -= lr * (x.T @ err) / n
        bias -= lr * float(np.mean(err))
    return weights, float(bias)


_WEIGHTS, _BIAS = _fit_logistic_weights(_SYNTHETIC_X, _SYNTHETIC_Y)


def extract_risk_features(telemetry: dict, hybrid_trust_score: float) -> dict[str, float]:
    """Normalize live database telemetry into bounded [0, 1] risk features."""
    telemetry = telemetry or {}
    failed_auth = (
        int(telemetry.get("password_failed_attempts", 0))
        + int(telemetry.get("otp_failed_attempts", 0))
        + int(telemetry.get("denied_audit_events", 0))
    )
    approved = int(telemetry.get("approved_permissions", 0))
    denied = int(telemetry.get("denied_permissions", 0)) + int(
        telemetry.get("revoked_permissions", 0)
    )
    total_perms = max(1, approved + denied + int(telemetry.get("expired_permissions", 0)))
    retrievals = max(1, int(telemetry.get("record_retrievals", 0)) + 1)
    emergencies = int(telemetry.get("emergency_accesses", 0))

    failed_auth_ratio = min(1.0, failed_auth / 8.0)
    denied_revoked_ratio = min(1.0, denied / float(total_perms))
    emergency_ratio = min(1.0, emergencies / float(retrievals + emergencies))
    low_trust_gap = max(0.0, min(1.0, (100.0 - float(hybrid_trust_score)) / 100.0))
    burst_rate = min(1.0, (failed_auth + denied + emergencies) / 10.0)

    return {
        "failed_auth_ratio": round(failed_auth_ratio, 4),
        "denied_revoked_ratio": round(denied_revoked_ratio, 4),
        "emergency_ratio": round(emergency_ratio, 4),
        "low_trust_gap": round(low_trust_gap, 4),
        "burst_rate": round(burst_rate, 4),
    }


def predict_access_risk(telemetry: dict, hybrid_trust_score: float) -> dict:
    """Predict access risk probability and level from telemetry + Hybrid Trust."""
    feats = extract_risk_features(telemetry, hybrid_trust_score)
    vec = np.array(
        [
            feats["failed_auth_ratio"],
            feats["denied_revoked_ratio"],
            feats["emergency_ratio"],
            feats["low_trust_gap"],
            feats["burst_rate"],
        ],
        dtype=float,
    )
    logit = float(vec @ _WEIGHTS + _BIAS)
    prob = float(1.0 / (1.0 + np.exp(-np.clip(logit, -30.0, 30.0))))

    if prob >= 0.70 or float(hybrid_trust_score) < 40.0:
        risk_level = "HIGH"
    elif prob >= 0.35 or float(hybrid_trust_score) < 65.0:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    factors = []
    if feats["failed_auth_ratio"] >= 0.25:
        factors.append("Elevated failed login/OTP/denied-access history")
    if feats["denied_revoked_ratio"] >= 0.35:
        factors.append("High ratio of denied or revoked consent requests")
    if feats["emergency_ratio"] >= 0.30:
        factors.append("Frequent emergency break-glass usage")
    if feats["low_trust_gap"] >= 0.45:
        factors.append("Low Hybrid Trust score")
    if not factors:
        factors.append("Behavior within normal synthetic baseline")

    return {
        "risk_probability": round(prob, 4),
        "risk_level": risk_level,
        "features": feats,
        "contributing_factors": factors,
        "model_note": MODEL_NOTE,
    }
