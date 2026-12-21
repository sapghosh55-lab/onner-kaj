
def calculate_trust(identity_verified, permission_verified,
                    integrity_verified, reliability=1.0):

    score = 0

    if identity_verified:
        score += 30

    if permission_verified:
        score += 30

    if integrity_verified:
        score += 30

    score += max(0, min(10, reliability * 10))

    return round(score, 2)


def storage_decision(trust_score, urgency, file_size_kb):
    if trust_score >= 80 and urgency == "High":
        return "Priority storage"

    if file_size_kb > 5000:
        return "Large-file storage"

    return "Standard storage"
