
def check_access(role, requester_id, patient_id, approved=False):
    if role == "patient" and requester_id == patient_id:
        return True, "Patient accessing own records"

    if role == "doctor" and approved:
        return True, "Patient permission verified"

    return False, "Access denied: authorization missing"
