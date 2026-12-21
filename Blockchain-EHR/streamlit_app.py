import pandas as pd
import streamlit as st

from modules import audit
from modules import cadac
from modules import database as db
from modules import storage
from modules import trust_engine

st.set_page_config(
    page_title="Secure EHR",
    page_icon="🏥",
    layout="wide",
)

ALLOWED_UPLOAD_TYPES = ["pdf", "txt", "png", "jpg", "jpeg"]


def init_app():
    """Initialize database schema and authentication session state."""
    try:
        db.init_db()
    except Exception as exc:
        st.error(f"Database initialization failed: {exc}")
        st.stop()

    if "user" not in st.session_state:
        st.session_state.user = None


def resolve_user_name(user_id, cache):
    """Return full name for a user ID with per-run caching."""
    if user_id not in cache:
        info = db.get_user(user_id)
        cache[user_id] = info["full_name"] if info else user_id
    return cache[user_id]


def integrity_label(is_valid):
    """Format integrity boolean as a readable status string."""
    return "Verified" if is_valid else "Tampered"


def log_download(actor_id, record_id, role):
    """Audit callback triggered when a user downloads a record."""
    try:
        audit.log_event(
            actor_id,
            "RECORD_DOWNLOADED",
            f"Record ID: {record_id} | Role: {role}",
        )
    except Exception:
        pass


def render_dataframe(rows, columns=None):
    """Render a list of dicts as a clean Streamlit dataframe."""
    df = pd.DataFrame(rows)
    if columns:
        df = df[[col for col in columns if col in df.columns]]
    st.dataframe(df, width="stretch", hide_index=True)


def render_auth_screen():
    """Render Login and Patient Registration interface."""
    st.title("🏥 Blockchain-Based Secure EHR")
    st.subheader("Electronic Health Records Management System")
    st.markdown("---")

    login_tab, register_tab = st.tabs(["Login", "Patient Registration"])

    with login_tab:
        st.subheader("Login to Your Account")
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Login", type="primary")

        if submitted:
            clean_username = username.strip()
            if not clean_username or not password:
                st.warning("Please enter both username and password.")
            else:
                try:
                    user = db.authenticate(clean_username, password)
                except Exception as exc:
                    st.error(f"Authentication error: {exc}")
                    user = None

                if user:
                    st.session_state.user = user
                    try:
                        audit.log_event(
                            user["id"],
                            "USER_LOGIN",
                            f"Role: {user['role']}",
                        )
                    except Exception:
                        pass
                    st.rerun()
                else:
                    try:
                        audit.log_event(
                            clean_username,
                            "LOGIN_FAILED",
                            "Invalid credentials",
                        )
                    except Exception:
                        pass
                    st.error("Invalid username or password.")

        st.info(
            "Demo Accounts — Doctor: `doctor` / `doctor123` | "
            "Auditor: `auditor` / `auditor123` | "
            "Admin: `admin` / `admin123`"
        )

    with register_tab:
        st.subheader("Create Patient Account")
        with st.form("register_form"):
            name = st.text_input("Full Name")
            new_username = st.text_input("Choose Username")
            new_password = st.text_input("Choose Password", type="password")
            reg_submitted = st.form_submit_button("Register", type="primary")

        if reg_submitted:
            clean_name = name.strip()
            clean_new_user = new_username.strip()
            if not clean_name or not clean_new_user or len(new_password) < 8:
                st.warning(
                    "Enter full name, username, and a password of at least 8 characters."
                )
            else:
                try:
                    success, result = db.register_patient(
                        clean_name, clean_new_user, new_password
                    )
                except Exception as exc:
                    success, result = False, str(exc)

                if success:
                    try:
                        audit.log_event(
                            result,
                            "PATIENT_REGISTERED",
                            f"Username: {clean_new_user}",
                        )
                    except Exception:
                        pass
                    st.success(
                        f"Account created! Patient ID: `{result}`. You can now log in."
                    )
                else:
                    st.error(result)


def render_sidebar(user):
    """Render sidebar navigation info and logout controls."""
    st.sidebar.title("🏥 Secure EHR")
    st.sidebar.markdown("---")
    st.sidebar.write(f"**User:** {user['full_name']}")
    st.sidebar.write(f"**User ID:** `{user['id']}`")
    st.sidebar.write(f"**Role:** {user['role'].capitalize()}")
    st.sidebar.markdown("---")

    if st.sidebar.button("Logout", width="stretch"):
        try:
            audit.log_event(user["id"], "USER_LOGOUT", f"Role: {user['role']}")
        except Exception:
            pass
        st.session_state.user = None
        st.rerun()


def render_patient_dashboard(user):
    """Render Patient Dashboard: upload, view, download, and manage permissions."""
    st.header("👤 Patient Dashboard")
    st.caption("Upload encrypted health records and control doctor access permissions.")

    try:
        records = db.get_patient_records(user["id"])
        permissions = db.get_permissions(patient_id=user["id"])
    except Exception as exc:
        st.error(f"Failed to load patient data: {exc}")
        return

    integrity_map = {r["id"]: storage.verify_integrity(r["id"]) for r in records}
    verified_count = sum(1 for ok in integrity_map.values() if ok)
    pending_reqs = [p for p in permissions if p["status"] == "pending"]
    approved_reqs = [p for p in permissions if p["status"] == "approved"]

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Uploaded Records", len(records))
    col2.metric("Integrity Verified", verified_count)
    col3.metric("Pending Requests", len(pending_reqs))
    col4.metric("Approved Accesses", len(approved_reqs))

    st.markdown("---")
    upload_tab, records_tab, permissions_tab = st.tabs(
        ["Upload Document", "My Medical Records", "Access Requests & Permissions"]
    )

    with upload_tab:
        st.subheader("Upload Encrypted Medical Document")
        uploaded_file = st.file_uploader(
            "Select a medical document (PDF, TXT, PNG, JPG)",
            type=ALLOWED_UPLOAD_TYPES,
        )
        urgency = st.selectbox("Clinical Urgency", ["Normal", "High"])

        if uploaded_file is not None:
            raw_bytes = uploaded_file.getvalue()
            file_size_kb = round(len(raw_bytes) / 1024, 2)
            st.write(
                f"**Selected:** `{uploaded_file.name}` ({file_size_kb} KB)"
            )

            if st.button("Encrypt & Store Record", type="primary"):
                if not raw_bytes:
                    st.warning("Cannot upload an empty file.")
                else:
                    try:
                        record_id, cid = storage.store_record(
                            user["id"], uploaded_file.name, raw_bytes
                        )
                        trust_score = trust_engine.calculate_trust(
                            identity_verified=True,
                            permission_verified=True,
                            integrity_verified=True,
                        )
                        tier = trust_engine.storage_decision(
                            trust_score, urgency, file_size_kb
                        )
                        st.success(
                            f"Record stored securely! Record ID: `{record_id}` | "
                            f"CID: `{cid}` | Trust Score: `{trust_score}` ({tier})"
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Failed to store record: {exc}")

    with records_tab:
        st.subheader("Uploaded Medical Records")
        if not records:
            st.info("No medical records uploaded yet.")
        else:
            table_rows = [
                {
                    "Record ID": r["id"],
                    "Filename": r["filename"],
                    "CID": r["cid"],
                    "Integrity": integrity_label(integrity_map[r["id"]]),
                    "Uploaded At": r["created_at"],
                }
                for r in records
            ]
            render_dataframe(table_rows)

            st.subheader("Download Personal Record")
            record_options = {
                f"{r['id']} — {r['filename']} ({integrity_label(integrity_map[r['id']])})": r
                for r in records
            }
            selected_label = st.selectbox(
                "Choose a record to download",
                list(record_options.keys()),
                key="patient_download_select",
            )
            selected_record = record_options[selected_label]

            allowed, reason = cadac.check_access(
                "patient", user["id"], selected_record["patient_id"]
            )
            if not allowed:
                st.error(reason)
            else:
                try:
                    file_bytes = storage.retrieve_record(selected_record["id"])
                except Exception as exc:
                    st.error(f"Error retrieving record: {exc}")
                    file_bytes = None

                if file_bytes is None:
                    st.error(
                        "Integrity check failed or file is missing. Download blocked."
                    )
                else:
                    st.download_button(
                        label=f"Download {selected_record['filename']}",
                        data=file_bytes,
                        file_name=selected_record["filename"],
                        mime="application/octet-stream",
                        key=f"patient_dl_{selected_record['id']}",
                        on_click=log_download,
                        args=(user["id"], selected_record["id"], "patient"),
                    )

    with permissions_tab:
        st.subheader("Pending Doctor Access Requests")
        user_cache = {}

        if not pending_reqs:
            st.info("No pending access requests.")
        else:
            for perm in pending_reqs:
                doctor_name = resolve_user_name(perm["doctor_id"], user_cache)
                with st.container(border=True):
                    c1, c2, c3 = st.columns([4, 1, 1])
                    c1.markdown(
                        f"**Doctor:** {doctor_name} (`{perm['doctor_id']}`)  \n"
                        f"**Record:** `{perm['record_id']}` — {perm['filename']}  \n"
                        f"**Requested:** {perm['created_at']}"
                    )
                    if c2.button(
                        "Approve",
                        key=f"approve_{perm['id']}",
                        type="primary",
                        width="stretch",
                    ):
                        if db.update_permission(perm["id"], "approved"):
                            audit.log_event(
                                user["id"],
                                "PERMISSION_APPROVED",
                                f"Permission {perm['id']} | Record {perm['record_id']} | Doctor {perm['doctor_id']}",
                            )
                            st.success("Permission approved.")
                            st.rerun()
                        else:
                            st.error("Failed to approve permission.")

                    if c3.button(
                        "Deny",
                        key=f"deny_{perm['id']}",
                        width="stretch",
                    ):
                        if db.update_permission(perm["id"], "denied"):
                            audit.log_event(
                                user["id"],
                                "PERMISSION_DENIED",
                                f"Permission {perm['id']} | Record {perm['record_id']} | Doctor {perm['doctor_id']}",
                            )
                            st.warning("Permission denied.")
                            st.rerun()
                        else:
                            st.error("Failed to deny permission.")

        st.subheader("Request & Permission History")
        if not permissions:
            st.info("No permission history found.")
        else:
            perm_rows = [
                {
                    "Permission ID": p["id"],
                    "Record ID": p["record_id"],
                    "Filename": p["filename"],
                    "Doctor ID": p["doctor_id"],
                    "Doctor Name": resolve_user_name(p["doctor_id"], user_cache),
                    "Status": p["status"].upper(),
                    "Requested At": p["created_at"],
                }
                for p in permissions
            ]
            render_dataframe(perm_rows)

            if approved_reqs:
                st.subheader("Revoke Approved Access")
                revoke_options = {
                    f"#{p['id']} — {p['record_id']} ({p['filename']}) -> {resolve_user_name(p['doctor_id'], user_cache)}": p
                    for p in approved_reqs
                }
                revoke_choice = st.selectbox(
                    "Select an approved permission to revoke",
                    list(revoke_options.keys()),
                )
                if st.button("Revoke Selected Permission"):
                    target_perm = revoke_options[revoke_choice]
                    if db.update_permission(target_perm["id"], "revoked"):
                        audit.log_event(
                            user["id"],
                            "PERMISSION_REVOKED",
                            f"Permission {target_perm['id']} | Record {target_perm['record_id']} | Doctor {target_perm['doctor_id']}",
                        )
                        st.success("Permission revoked.")
                        st.rerun()
                    else:
                        st.error("Failed to revoke permission.")


def render_doctor_dashboard(user):
    """Render Doctor Dashboard: browse records, request access, verify & download."""
    st.header("🩺 Doctor Dashboard")
    st.caption(
        "Request patient authorization, monitor request status, and retrieve verified records."
    )

    try:
        all_records = db.get_all_records()
        my_permissions = db.get_permissions(doctor_id=user["id"])
    except Exception as exc:
        st.error(f"Failed to load doctor dashboard data: {exc}")
        return

    perm_by_record = {p["record_id"]: p for p in my_permissions}
    pending_reqs = [p for p in my_permissions if p["status"] == "pending"]
    approved_reqs = [p for p in my_permissions if p["status"] == "approved"]
    integrity_map = {r["id"]: storage.verify_integrity(r["id"]) for r in all_records}

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Available Patient Records", len(all_records))
    col2.metric("Pending Requests", len(pending_reqs))
    col3.metric("Approved Requests", len(approved_reqs))
    col4.metric(
        "Accessible & Verified",
        sum(
            1
            for r in all_records
            if db.has_access(r["id"], user["id"]) and integrity_map[r["id"]]
        ),
    )

    st.markdown("---")
    browse_tab, requests_tab, retrieve_tab = st.tabs(
        [
            "Patient Records & Request Access",
            "My Access Requests",
            "Retrieve Authorized Records",
        ]
    )

    user_cache = {}

    with browse_tab:
        st.subheader("Available Patient Records")
        if not all_records:
            st.info("No patient records exist in the system yet.")
        else:
            record_rows = [
                {
                    "Record ID": r["id"],
                    "Patient ID": r["patient_id"],
                    "Patient Name": resolve_user_name(r["patient_id"], user_cache),
                    "Filename": r["filename"],
                    "CID": r["cid"],
                    "Integrity": integrity_label(integrity_map[r["id"]]),
                    "My Access": (
                        perm_by_record[r["id"]]["status"].upper()
                        if r["id"] in perm_by_record
                        else "NOT REQUESTED"
                    ),
                    "Created At": r["created_at"],
                }
                for r in all_records
            ]
            render_dataframe(record_rows)

            st.subheader("Request Patient Permission")
            req_options = {
                f"{r['id']} — {r['filename']} (Patient: {resolve_user_name(r['patient_id'], user_cache)} [{r['patient_id']}])": r
                for r in all_records
            }
            chosen_label = st.selectbox(
                "Select a record to request access",
                list(req_options.keys()),
                key="doctor_request_select",
            )
            chosen_record = req_options[chosen_label]

            if st.button("Request Access", type="primary"):
                try:
                    ok, msg = db.request_access(
                        chosen_record["id"],
                        chosen_record["patient_id"],
                        user["id"],
                    )
                except Exception as exc:
                    ok, msg = False, str(exc)

                if ok:
                    audit.log_event(
                        user["id"],
                        "ACCESS_REQUESTED",
                        f"Record ID: {chosen_record['id']} | Patient: {chosen_record['patient_id']}",
                    )
                    st.success(msg)
                    st.rerun()
                else:
                    st.warning(msg)

    with requests_tab:
        st.subheader("Pending & Approved Requests")
        if not my_permissions:
            st.info("You have not submitted any access requests yet.")
        else:
            pending_tab, approved_tab, all_tab = st.tabs(
                [
                    f"Pending ({len(pending_reqs)})",
                    f"Approved ({len(approved_reqs)})",
                    f"All ({len(my_permissions)})",
                ]
            )

            def format_perm_rows(items):
                return [
                    {
                        "Permission ID": p["id"],
                        "Record ID": p["record_id"],
                        "Filename": p["filename"],
                        "Patient ID": p["patient_id"],
                        "Patient Name": resolve_user_name(p["patient_id"], user_cache),
                        "Status": p["status"].upper(),
                        "Requested At": p["created_at"],
                    }
                    for p in items
                ]

            with pending_tab:
                if pending_reqs:
                    render_dataframe(format_perm_rows(pending_reqs))
                else:
                    st.info("No pending requests.")

            with approved_tab:
                if approved_reqs:
                    render_dataframe(format_perm_rows(approved_reqs))
                else:
                    st.info("No approved requests.")

            with all_tab:
                render_dataframe(format_perm_rows(my_permissions))

    with retrieve_tab:
        st.subheader("Retrieve & Download Authorized Records")
        if not all_records:
            st.info("No records available.")
        else:
            retrieve_options = {
                f"{r['id']} — {r['filename']} (Patient: {r['patient_id']} | Status: {perm_by_record[r['id']]['status'].upper() if r['id'] in perm_by_record else 'NO REQUEST'})": r
                for r in all_records
            }
            selected_ret_label = st.selectbox(
                "Select a record to verify and retrieve",
                list(retrieve_options.keys()),
                key="doctor_retrieve_select",
            )
            target_rec = retrieve_options[selected_ret_label]

            has_perm = db.has_access(target_rec["id"], user["id"])
            allowed, auth_msg = cadac.check_access(
                "doctor", user["id"], target_rec["patient_id"], approved=has_perm
            )
            intact = integrity_map.get(target_rec["id"], False)
            trust_score = trust_engine.calculate_trust(
                identity_verified=True,
                permission_verified=allowed,
                integrity_verified=intact,
            )

            m1, m2, m3 = st.columns(3)
            m1.metric("Authorization", "Approved" if allowed else "Denied")
            m2.metric("Record Integrity", integrity_label(intact))
            m3.metric("Trust Score", f"{trust_score} / 100")

            if not allowed:
                st.warning(auth_msg)
            elif not intact:
                st.error(
                    "Record integrity verification failed! Possible tampering detected; retrieval blocked."
                )
            else:
                try:
                    data = storage.retrieve_record(target_rec["id"])
                except Exception as exc:
                    st.error(f"Failed to decrypt record: {exc}")
                    data = None

                if data is None:
                    st.error("Unable to retrieve record.")
                else:
                    st.success(f"{auth_msg}. Integrity verified.")
                    st.download_button(
                        label=f"Download {target_rec['filename']}",
                        data=data,
                        file_name=target_rec["filename"],
                        mime="application/octet-stream",
                        key=f"doctor_dl_{target_rec['id']}",
                        on_click=log_download,
                        args=(user["id"], target_rec["id"], "doctor"),
                    )


def render_auditor_dashboard(user):
    """Render Auditor Dashboard: audit logs, ledger entries, and hash-chain verification."""
    st.header("📋 Auditor Dashboard")
    st.caption(
        "Verify blockchain ledger integrity, review audit trails, and monitor access history."
    )

    try:
        logs = audit.get_logs()
        ledger = audit.get_ledger()
        chain_valid = audit.verify_ledger()
        permissions = db.get_permissions()
    except Exception as exc:
        st.error(f"Failed to load audit data: {exc}")
        return

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Audit Events", len(logs))
    col2.metric("Ledger Entries", len(ledger))
    col3.metric("Hash Chain Status", "Valid" if chain_valid else "Compromised")
    col4.metric("Access Requests Logged", len(permissions))

    st.markdown("---")
    st.subheader("Ledger Hash-Chain Verification")

    v_col1, v_col2 = st.columns([3, 1])
    if chain_valid:
        v_col1.success("Hash chain verified: all ledger blocks and links are intact.")
    else:
        v_col1.error(
            "Hash chain verification FAILED: tampering or hash mismatch detected in ledger!"
        )

    if v_col2.button("Re-verify Hash Chain", type="primary", width="stretch"):
        recheck = audit.verify_ledger()
        audit.log_event(
            user["id"],
            "LEDGER_VERIFIED",
            f"Chain valid: {recheck}",
        )
        st.rerun()

    audit_tab, ledger_tab, access_tab = st.tabs(
        ["Audit Logs", "Blockchain Ledger", "Access History"]
    )

    with audit_tab:
        st.subheader("System Activity & Audit Logs")
        if not logs:
            st.info("No audit logs recorded yet.")
        else:
            events = sorted({entry["event"] for entry in logs})
            selected_event = st.selectbox(
                "Filter by Event Type", ["ALL"] + events
            )
            filtered_logs = (
                logs
                if selected_event == "ALL"
                else [e for e in logs if e["event"] == selected_event]
            )
            render_dataframe(filtered_logs)

    with ledger_tab:
        st.subheader("Immutable Ledger Entries")
        if not ledger:
            st.info("No ledger entries recorded yet.")
        else:
            render_dataframe(ledger)

    with access_tab:
        st.subheader("Record Access & Permission History")
        if not permissions:
            st.info("No access requests have been made yet.")
        else:
            render_dataframe(permissions)


def render_admin_dashboard(user):
    """Render Admin Dashboard: patients, records, integrity monitoring, tamper detection."""
    st.header("🛡️ Administrator Dashboard")
    st.caption(
        "Oversee registered patients, monitor encrypted record integrity, and review tamper detection."
    )

    try:
        patients = db.get_all_patients()
        records = db.get_all_records()
        chain_valid = audit.verify_ledger()
    except Exception as exc:
        st.error(f"Failed to load administration data: {exc}")
        return

    integrity_results = {r["id"]: storage.verify_integrity(r["id"]) for r in records}
    verified_count = sum(1 for ok in integrity_results.values() if ok)
    tampered_records = [r for r in records if not integrity_results[r["id"]]]

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Registered Patients", len(patients))
    col2.metric("Total Records", len(records))
    col3.metric("Integrity Verified", verified_count)
    col4.metric("Tampered / Missing", len(tampered_records))

    st.markdown("---")
    patients_tab, records_tab, tamper_tab = st.tabs(
        [
            "Registered Patients",
            "Uploaded Records & Integrity",
            "Tamper Detection & Diagnostics",
        ]
    )

    with patients_tab:
        st.subheader("Registered Patients")
        if not patients:
            st.info("No patients registered yet.")
        else:
            counts_by_patient = {}
            for r in records:
                counts_by_patient[r["patient_id"]] = (
                    counts_by_patient.get(r["patient_id"], 0) + 1
                )

            patient_rows = [
                {
                    "Patient ID": p["id"],
                    "Full Name": p["full_name"],
                    "Uploaded Records": counts_by_patient.get(p["id"], 0),
                }
                for p in patients
            ]
            render_dataframe(patient_rows)

    with records_tab:
        st.subheader("All Uploaded Records & Integrity Status")
        if not records:
            st.info("No records uploaded yet.")
        else:
            record_rows = [
                {
                    "Record ID": r["id"],
                    "Patient ID": r["patient_id"],
                    "Filename": r["filename"],
                    "CID": r["cid"],
                    "Integrity": integrity_label(integrity_results[r["id"]]),
                    "Trust Score": trust_engine.calculate_trust(
                        identity_verified=True,
                        permission_verified=True,
                        integrity_verified=integrity_results[r["id"]],
                    ),
                    "Created At": r["created_at"],
                }
                for r in records
            ]
            render_dataframe(record_rows)

    with tamper_tab:
        st.subheader("Tamper Detection Results")
        if st.button("Run Integrity Scan", type="primary"):
            audit.log_event(
                user["id"],
                "ADMIN_INTEGRITY_SCAN",
                f"Verified: {verified_count} | Tampered: {len(tampered_records)} | Ledger Valid: {chain_valid}",
            )
            st.success("Integrity scan completed and logged.")

        if not records:
            st.info("No records available to scan.")
        elif tampered_records:
            st.error(
                f"Tamper alert: {len(tampered_records)} record(s) failed SHA-256 integrity verification!"
            )
            tamper_rows = [
                {
                    "Record ID": r["id"],
                    "Patient ID": r["patient_id"],
                    "Filename": r["filename"],
                    "CID": r["cid"],
                    "Status": "TAMPERED / MISSING",
                }
                for r in tampered_records
            ]
            render_dataframe(tamper_rows)
        else:
            st.success("All uploaded records passed SHA-256 integrity verification.")

        st.write(
            f"**Ledger Hash Chain Status:** {'Valid' if chain_valid else 'Compromised'}"
        )

        if records:
            with st.expander("Tamper Detection Test (Demo Simulation)"):
                st.warning(
                    "Simulating tampering modifies the encrypted file on disk and triggers integrity failure."
                )
                sim_options = {
                    f"{r['id']} — {r['filename']} ({integrity_label(integrity_results[r['id']])})": r["id"]
                    for r in records
                }
                sim_label = st.selectbox(
                    "Select a record for tamper simulation",
                    list(sim_options.keys()),
                )
                if st.button("Simulate File Tampering"):
                    target_id = sim_options[sim_label]
                    if storage.tamper_record(target_id):
                        st.error(
                            f"Simulated tampering applied to record `{target_id}`."
                        )
                        st.rerun()
                    else:
                        st.error(f"Could not tamper record `{target_id}`.")


def main():
    init_app()
    user = st.session_state.user

    if user is None:
        render_auth_screen()
        return

    render_sidebar(user)

    role = user.get("role")
    if role == "patient":
        render_patient_dashboard(user)
    elif role == "doctor":
        render_doctor_dashboard(user)
    elif role == "auditor":
        render_auditor_dashboard(user)
    elif role == "admin":
        render_admin_dashboard(user)
    else:
        st.error(f"Unknown user role: {role}")


if __name__ == "__main__":
    main()
