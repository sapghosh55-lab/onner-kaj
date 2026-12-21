
import streamlit as st
import pandas as pd

from modules.database import (
    init_db,
    register_patient,
    authenticate,
    get_all_patients,
    get_all_records,
    get_patient_records,
    request_access,
    get_permissions,
    update_permission,
    has_access,
    add_audit,
    get_audit_logs,
    get_ledger,
    verify_ledger
)

from modules.storage import (
    store_record,
    retrieve_record,
    verify_record
)

from modules.cadac import evaluate_access
from modules.trust_engine import calculate_trust
from modules.audit import log_event


# ----------------------------------
# APPLICATION CONFIGURATION
# ----------------------------------

st.set_page_config(
    page_title="Blockchain EHR",
    page_icon="🏥",
    layout="wide"
)

init_db()

if "user" not in st.session_state:
    st.session_state.user = None


# ----------------------------------
# HELPER FUNCTIONS
# ----------------------------------

def record_event(actor, event, details=""):
    try:
        log_event(actor, event, details)
    except Exception as e:
        st.error(f"Audit logging failed: {e}")


def logout():
    st.session_state.user = None
    st.rerun()


# ----------------------------------
# HEADER
# ----------------------------------

st.title("🏥 Blockchain-Based Electronic Health Records")
st.caption(
    "Secure Medical Records | Patient Consent | "
    "Encrypted Storage | Blockchain Audit"
)

st.divider()


# ----------------------------------
# LOGIN AND REGISTRATION
# ----------------------------------

if st.session_state.user is None:

    st.subheader("Welcome to Blockchain EHR")

    login_tab, register_tab = st.tabs(
        ["Login", "Patient Registration"]
    )

    with login_tab:

        with st.form("login_form"):

            username = st.text_input("Username")
            password = st.text_input(
                "Password",
                type="password"
            )

            login_button = st.form_submit_button(
                "Login",
                use_container_width=True
            )

            if login_button:

                user = authenticate(username, password)

                if user:
                    st.session_state.user = user

                    record_event(
                        user["id"],
                        "USER_LOGIN",
                        "Successful login"
                    )

                    st.rerun()

                else:
                    st.error("Invalid username or password")

    with register_tab:

        with st.form("register_form"):

            name = st.text_input("Full Name")
            new_username = st.text_input("Create Username")
            new_password = st.text_input(
                "Create Password",
                type="password"
            )

            confirm_password = st.text_input(
                "Confirm Password",
                type="password"
            )

            register_button = st.form_submit_button(
                "Register as Patient",
                use_container_width=True
            )

            if register_button:

                if not name.strip() or not new_username.strip():
                    st.error("Please fill all required fields")

                elif len(new_password) < 8:
                    st.error("Password must contain at least 8 characters")

                elif new_password != confirm_password:
                    st.error("Passwords do not match")

                else:
                    success, result = register_patient(
                        name.strip(),
                        new_username.strip(),
                        new_password
                    )

                    if success:
                        st.success(
                            f"Registration successful! Your Patient ID is {result}"
                        )
                        record_event(
                            result,
                            "PATIENT_REGISTERED",
                            "New patient account created"
                        )
                    else:
                        st.error(result)

    st.info(
        "Demo Doctor: doctor / doctor123\n\n"
        "Demo Auditor: auditor / auditor123"
    )

    st.stop()


# ----------------------------------
# AUTHENTICATED USER
# ----------------------------------

user = st.session_state.user

st.sidebar.title("🏥 Blockchain EHR")

st.sidebar.success(
    f"Logged in: {user['full_name']}"
)

st.sidebar.write(f"User ID: {user['id']}")
st.sidebar.write(f"Role: {user['role'].upper()}")

st.sidebar.button(
    "Logout",
    on_click=logout,
    use_container_width=True
)


# ==================================
# PATIENT DASHBOARD
# ==================================

if user["role"] == "patient":

    st.header("👤 Patient Dashboard")

    upload_page, records_page, consent_page = st.tabs(
        ["Upload Medical Record", "My Records", "Manage Consent"]
    )

    # ----------------------------------
    # UPLOAD
    # ----------------------------------

    with upload_page:

        st.subheader("Upload Medical Document")

        uploaded_file = st.file_uploader(
            "Choose your medical file",
            type=["pdf", "txt", "png", "jpg", "jpeg", "docx"]
        )

        if uploaded_file:

            st.write("Filename:", uploaded_file.name)
            st.write("File size:", uploaded_file.size, "bytes")

            if st.button("Encrypt and Upload"):

                try:
                    result = store_record(
                        user["id"],
                        uploaded_file.name,
                        uploaded_file.getvalue()
                    )

                    record_event(
                        user["id"],
                        "RECORD_UPLOADED",
                        f"Record ID: {result['id']}"
                    )

                    st.success("Medical record encrypted and stored!")

                    st.write("Record ID:", result["id"])
                    st.write("SHA-256:", result["hash"])
                    st.write("Storage ID:", result["cid"])

                except Exception as e:
                    st.error(f"Upload failed: {e}")

    # ----------------------------------
    # MY RECORDS
    # ----------------------------------

    with records_page:

        st.subheader("My Medical Records")

        records = get_patient_records(user["id"])

        if records:

            st.dataframe(
                pd.DataFrame(records)[
                    ["id", "filename", "file_hash", "created_at"]
                ],
                use_container_width=True
            )

            selected_record = st.selectbox(
                "Select a record to verify",
                records,
                format_func=lambda r: r["filename"] + " (" + r["id"][:8] + ")"
            )

            if st.button("Verify Record Integrity"):

                valid = verify_record(selected_record["id"])

                if valid:
                    st.success("Record integrity verified successfully")
                else:
                    st.error("Integrity verification failed!")

        else:
            st.info("You have not uploaded any records yet.")

    # ----------------------------------
    # CONSENT MANAGEMENT
    # ----------------------------------

    with consent_page:

        st.subheader("Doctor Access Requests")

        requests = get_permissions(patient_id=user["id"])

        if requests:

            for req in requests:

                with st.container(border=True):

                    st.write("Record:", req["filename"])
                    st.write("Doctor ID:", req["doctor_id"])
                    st.write("Status:", req["status"].upper())

                    if req["status"] == "pending":

                        col1, col2 = st.columns(2)

                        with col1:

                            if st.button(
                                "Approve",
                                key=f"approve_{req['id']}"
                            ):

                                update_permission(
                                    req["id"],
                                    "approved"
                                )

                                record_event(
                                    user["id"],
                                    "CONSENT_APPROVED",
                                    f"Permission ID: {req['id']}"
                                )

                                st.rerun()

                        with col2:

                            if st.button(
                                "Deny",
                                key=f"deny_{req['id']}"
                            ):

                                update_permission(
                                    req["id"],
                                    "denied"
                                )

                                record_event(
                                    user["id"],
                                    "CONSENT_DENIED",
                                    f"Permission ID: {req['id']}"
                                )

                                st.rerun()

                    elif req["status"] == "approved":

                        if st.button(
                            "Revoke Access",
                            key=f"revoke_{req['id']}"
                        ):

                            update_permission(
                                req["id"],
                                "revoked"
                            )

                            record_event(
                                user["id"],
                                "CONSENT_REVOKED",
                                f"Permission ID: {req['id']}"
                            )

                            st.rerun()

        else:
            st.info("No doctor access requests yet.")


# ==================================
# DOCTOR DASHBOARD
# ==================================

elif user["role"] == "doctor":

    st.header("🩺 Doctor Dashboard")

    request_page, access_page = st.tabs(
        ["Request Patient Records", "Approved Records"]
    )

    # ----------------------------------
    # REQUEST RECORDS
    # ----------------------------------

    with request_page:

        st.subheader("Available Patient Records")

        records = get_all_records()

        if records:

            selected = st.selectbox(
                "Choose a medical record",
                records,
                format_func=lambda r:
                    r["filename"] + " | " + r["patient_id"]
            )

            if st.button("Request Patient Consent"):

                success, message = request_access(
                    selected["id"],
                    selected["patient_id"],
                    user["id"]
                )

                if success:

                    record_event(
                        user["id"],
                        "ACCESS_REQUESTED",
                        f"Record ID: {selected['id']}"
                    )

                    st.success(message)

                else:
                    st.warning(message)

        else:
            st.info("No patient records are available.")

    # ----------------------------------
    # APPROVED RECORDS
    # ----------------------------------

    with access_page:

        st.subheader("Approved Medical Records")

        permissions = get_permissions(
            doctor_id=user["id"]
        )

        approved = [
            p for p in permissions
            if p["status"] == "approved"
        ]

        if approved:

            selected_permission = st.selectbox(
                "Choose an approved record",
                approved,
                format_func=lambda p:
                    p["filename"] + " | " + p["patient_id"]
            )

            if st.button("Authorize and Retrieve Record"):

                record = next(
                    (
                        r for r in get_all_records()
                        if r["id"] == selected_permission["record_id"]
                    ),
                    None
                )

                if not record:
                    st.error("Record not found.")

                elif not has_access(
                    record["id"],
                    user["id"]
                ):
                    st.error("Permission has been revoked or denied.")

                else:

                    permission = {
                        **selected_permission,
                        "patient_id": record["patient_id"]
                    }

                    decision = evaluate_access(
                        user,
                        record,
                        permission,
                        {"purpose": "treatment"}
                    )

                    st.write("CADAC Decision:", decision["reason"])

                    trust = calculate_trust(
                        verified=False,
                        successful_accesses=0,
                        denied_attempts=0,
                        suspicious_activity=0
                    )

                    st.metric(
                        "Supplementary Trust Score",
                        f"{trust['trust_score']}/100"
                    )

                    if decision["allowed"]:

                        data = retrieve_record(record["id"])

                        if data is not None:

                            record_event(
                                user["id"],
                                "RECORD_RETRIEVED",
                                f"Record ID: {record['id']}"
                            )

                            st.success("Access granted!")

                            st.download_button(
                                "Download Decrypted Medical Record",
                                data=data,
                                file_name=record["filename"],
                                mime="application/octet-stream"
                            )

                        else:
                            st.error(
                                "Record retrieval or integrity verification failed."
                            )

                    else:

                        record_event(
                            user["id"],
                            "ACCESS_DENIED",
                            decision["reason"]
                        )

                        st.error("Access denied.")

        else:
            st.info("No approved medical records available.")


# ==================================
# AUDITOR DASHBOARD
# ==================================

elif user["role"] in ("auditor", "admin"):

    st.header("🔍 Auditor Dashboard")

    audit_tab, ledger_tab, records_tab = st.tabs(
        ["Audit Logs", "Blockchain Ledger", "Record Integrity"]
    )

    # ----------------------------------
    # AUDIT LOGS
    # ----------------------------------

    with audit_tab:

        logs = get_audit_logs()

        st.metric("Total Audit Events", len(logs))

        if logs:

            st.dataframe(
                pd.DataFrame(logs),
                use_container_width=True
            )

        else:
            st.info("No audit events recorded.")

    # ----------------------------------
    # LEDGER
    # ----------------------------------

    with ledger_tab:

        valid = verify_ledger()

        if valid:
            st.success("Blockchain Ledger: VALID")
        else:
            st.error("Blockchain Ledger: INVALID")

        ledger = get_ledger()

        st.metric("Total Ledger Entries", len(ledger))

        if ledger:
            st.dataframe(
                pd.DataFrame(ledger),
                use_container_width=True
            )

    # ----------------------------------
    # RECORD INTEGRITY
    # ----------------------------------

    with records_tab:

        records = get_all_records()

        st.subheader("Medical Record Integrity Verification")

        if records:

            for record in records:

                with st.container(border=True):

                    st.write("Filename:", record["filename"])
                    st.write("Patient ID:", record["patient_id"])

                    if st.button(
                        "Verify",
                        key=f"verify_{record['id']}"
                    ):

                        if verify_record(record["id"]):
                            st.success("Integrity verified")
                        else:
                            st.error("Integrity verification failed")

        else:
            st.info("No medical records available.")


# ==================================
# FOOTER
# ==================================

st.divider()

st.caption(
    "Blockchain EHR Prototype | "
    "Encrypted Storage | Consent-Based Access | Audit Monitoring"
)
