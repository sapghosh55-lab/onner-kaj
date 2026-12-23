import pandas as pd
import streamlit as st

from modules.authenticator import (
    ISSUER_NAME,
    MAX_OTP_ATTEMPTS,
    OTP_LOCKOUT_SECONDS,
    decrypt_totp_secret,
    encrypt_totp_secret,
    find_matching_timestep,
    generate_provisioning_uri,
    generate_qr_code,
    generate_totp_secret,
    is_2fa_mandatory,
    is_lockout_active,
    is_valid_otp_format,
)
from modules.audit import log_event, verify_ledger as verify_audit_ledger
from modules.cadac import authorize_permission_action, evaluate_access
from modules.database import (
    MAX_PASSWORD_ATTEMPTS,
    authenticate_with_status,
    create_auth_session,
    create_staff_user,
    disable_user_totp,
    get_active_permissions,
    get_all_patients,
    get_all_records,
    get_all_users_security_overview,
    get_audit_logs,
    get_auth_session,
    get_ledger,
    get_patient_records,
    get_pending_requests,
    get_permissions,
    get_record,
    get_user_by_id,
    get_user_totp_state,
    has_access,
    has_user_with_role,
    init_db,
    mark_auth_session_otp_verified,
    record_otp_failure,
    register_patient,
    request_access,
    reset_otp_failures,
    revoke_auth_session,
    save_user_totp_enrollment,
    update_permission,
    verify_ledger,
)
from modules.storage import (
    retrieve_record,
    store_record,
    verify_record,
)
from modules.trust_engine import calculate_trust


# ----------------------------------
# APPLICATION CONFIGURATION
# ----------------------------------

st.set_page_config(
    page_title="Blockchain EHR",
    page_icon="🏥",
    layout="wide",
)

init_db()


ROLE_DISPLAY = {
    "patient": {
        "label": "Patient",
        "icon": ":material/person:",
        "summary": "Upload medical records, verify integrity, and manage doctor consent.",
    },
    "doctor": {
        "label": "Doctor",
        "icon": ":material/stethoscope:",
        "summary": "Request patient consent and view approved records (2FA required).",
    },
    "admin": {
        "label": "Host",
        "icon": ":material/dns:",
        "summary": "Create Doctor & Auditor accounts and monitor system integrity (2FA required).",
    },
    "auditor": {
        "label": "Auditor",
        "icon": ":material/fact_check:",
        "summary": "Inspect audit logs, ledger chain, and file integrity (2FA required).",
    },
}


def _role_label(role):
    key = (role or "").strip().lower()
    return ROLE_DISPLAY.get(key, {}).get("label", key.capitalize() or "Unknown")


def _init_session_state():
    """Initialize authentication and 2FA workflow session state keys."""
    st.session_state.setdefault("auth_token", None)
    st.session_state.setdefault("user", None)
    st.session_state.setdefault("user_id", None)
    st.session_state.setdefault("username", None)
    st.session_state.setdefault("role", None)
    st.session_state.setdefault("authenticated", False)
    st.session_state.setdefault("selected_login_role", None)
    st.session_state.setdefault("pending_totp_secret", None)
    st.session_state.setdefault("pending_totp_user_id", None)
    st.session_state.setdefault("patient_2fa_setup_active", False)
    st.session_state.setdefault("mandatory_enroll_logged_for", None)
    st.session_state.setdefault("doctor_request_feedback", None)


_init_session_state()


# ----------------------------------
# HELPER FUNCTIONS
# ----------------------------------

def record_event(actor, event, details=""):
    try:
        log_event(actor, event, details)
    except Exception as e:
        st.error(f"Audit logging failed: {e}")


def _clear_auth_state():
    st.session_state.clear()
    _init_session_state()


def logout(log_audit=True):
    token = st.session_state.get("auth_token")
    current_user = st.session_state.get("user")
    if token:
        revoke_auth_session(token)
    if log_audit and isinstance(current_user, dict) and current_user.get("id"):
        record_event(
            current_user["id"],
            "USER_LOGOUT",
            f"Role: {current_user.get('role', 'unknown')} | Session closed",
        )
    _clear_auth_state()
    st.rerun()


def resolve_auth_context():
    """Resolve current authentication stage strictly from SQLite session & user records.

    Never trusts client-modifiable session_state fields alone for role or 2FA status.
    Returns ``(stage, db_user)`` where stage is one of:
    ``"unauthenticated"``, ``"mandatory_enroll"``, ``"verify_otp"``, ``"authenticated"``.
    """
    token = st.session_state.get("auth_token")
    if not token:
        st.session_state.user = None
        st.session_state.user_id = None
        st.session_state.username = None
        st.session_state.role = None
        st.session_state.authenticated = False
        return "unauthenticated", None

    session_row = get_auth_session(token)
    if not session_row or not session_row.get("password_verified"):
        _clear_auth_state()
        return "unauthenticated", None

    db_user = get_user_by_id(session_row["user_id"])
    if not db_user:
        revoke_auth_session(token)
        _clear_auth_state()
        return "unauthenticated", None

    # Keep display/session identity fields synchronized with the authoritative DB record.
    st.session_state.user = db_user
    st.session_state.user_id = db_user["id"]
    st.session_state.username = db_user["username"]
    st.session_state.role = db_user["role"]

    mandatory = is_2fa_mandatory(db_user["role"])
    enrolled_and_enabled = bool(db_user["totp_enabled"]) and bool(db_user["totp_enrolled"])

    if mandatory and not enrolled_and_enabled:
        st.session_state.authenticated = False
        return "mandatory_enroll", db_user

    if (mandatory or bool(db_user["totp_enabled"])) and not session_row.get("otp_verified"):
        st.session_state.authenticated = False
        return "verify_otp", db_user

    st.session_state.authenticated = True
    return "authenticated", db_user


def _get_or_create_pending_secret(user_id):
    if (
        not st.session_state.get("pending_totp_secret")
        or st.session_state.get("pending_totp_user_id") != user_id
    ):
        st.session_state.pending_totp_secret = generate_totp_secret()
        st.session_state.pending_totp_user_id = user_id
    return st.session_state.pending_totp_secret


def render_totp_enrollment_panel(user, *, mandatory=False, key_prefix="enroll"):
    """Render QR code, manual secret key, and OTP verification for 2FA enrollment."""
    secret = _get_or_create_pending_secret(user["id"])
    uri = generate_provisioning_uri(secret, user["username"], issuer_name=ISSUER_NAME)
    qr_png = generate_qr_code(uri)

    col_qr, col_info = st.columns([1, 2])
    with col_qr:
        st.image(
            qr_png,
            caption="Scan with Google Authenticator, Microsoft Authenticator, or any TOTP app",
            alt="QR code for enrolling in two-factor authentication",
            width=240,
        )

    with col_info:
        st.markdown("**Step 1:** Open your authenticator app and scan the QR code.")
        st.markdown("**Or enter this setup key manually:**")
        st.code(secret, language=None)
        st.caption(
            f"Issuer: {ISSUER_NAME} | Account: {user['username']} | "
            "Type: Time-based (TOTP, 6 digits, 30 seconds)"
        )
        if st.button(
            "Generate new setup key",
            key=f"{key_prefix}_regen_secret",
            icon=":material/refresh:",
        ):
            st.session_state.pending_totp_secret = generate_totp_secret()
            st.session_state.pending_totp_user_id = user["id"]
            st.rerun()

    st.markdown("**Step 2:** Enter the 6-digit verification code shown in your app.")
    with st.form(f"{key_prefix}_totp_form"):
        otp_code = st.text_input(
            "6-digit verification code",
            max_chars=6,
            placeholder="123456",
            key=f"{key_prefix}_totp_input",
        )
        submit_label = (
            "Verify and complete mandatory 2FA enrollment"
            if mandatory
            else "Verify and enable 2FA"
        )
        submitted = st.form_submit_button(
            submit_label,
            type="primary",
            width="stretch",
        )

    if submitted:
        if not is_valid_otp_format(otp_code):
            record_event(
                user["id"],
                "2FA_ENROLLMENT_FAILED",
                f"Role: {user['role']} | Invalid OTP format during enrollment",
            )
            st.error("Please enter a valid 6-digit numeric code.")
            return False

        matched_step = find_matching_timestep(secret, otp_code)
        if matched_step is None:
            record_event(
                user["id"],
                "2FA_ENROLLMENT_FAILED",
                f"Role: {user['role']} | Invalid OTP during enrollment",
            )
            st.error(
                "Invalid verification code. Confirm your device clock is accurate and try again."
            )
            return False

        encrypted_secret = encrypt_totp_secret(secret)
        if not save_user_totp_enrollment(user["id"], encrypted_secret):
            st.error("Unable to save 2FA configuration. Please try again.")
            return False

        if st.session_state.get("auth_token"):
            mark_auth_session_otp_verified(st.session_state.auth_token)

        st.session_state.pending_totp_secret = None
        st.session_state.pending_totp_user_id = None
        st.session_state.patient_2fa_setup_active = False

        record_event(
            user["id"],
            "2FA_ENROLLED",
            f"Role: {user['role']} | {'Mandatory' if mandatory else 'Optional'} TOTP 2FA enabled",
        )
        if mandatory:
            record_event(
                user["id"],
                "OTP_VERIFIED",
                f"Role: {user['role']} | Enrollment OTP verified",
            )
            record_event(
                user["id"],
                "USER_LOGIN",
                f"Role: {user['role']} | Authenticated session established after mandatory 2FA enrollment",
            )

        st.success("Two-factor authentication has been verified and enabled.")
        st.rerun()

    return False


def render_security_settings(user):
    """Render Security Settings tab for managing or viewing TOTP 2FA."""
    fresh_user = get_user_by_id(user["id"]) or user
    mandatory = is_2fa_mandatory(fresh_user["role"])
    enabled = bool(fresh_user["totp_enabled"]) and bool(fresh_user["totp_enrolled"])

    st.subheader("Security settings & two-factor authentication")

    with st.container(border=True):
        c1, c2 = st.columns(2)
        c1.metric("Account role", _role_label(fresh_user["role"]))
        if mandatory:
            c2.metric("2FA status", "Enabled (Mandatory)")
        elif enabled:
            c2.metric("2FA status", "Enabled (Optional)")
        else:
            c2.metric("2FA status", "Disabled (Optional)")

    if mandatory:
        st.info(
            f"Two-factor authentication is mandatory for the {_role_label(fresh_user['role'])} role "
            "and is active on your account. It cannot be disabled.",
            icon=":material/verified_user:",
        )
        return

    # Patient role: optional 2FA enrollment / disablement
    if not enabled:
        st.info(
            "Protect your patient account with a 6-digit code from Google Authenticator, "
            "Microsoft Authenticator, or any TOTP-compatible app.",
            icon=":material/security:",
        )
        if not st.session_state.get("patient_2fa_setup_active"):
            if st.button(
                "Set up two-factor authentication",
                type="primary",
                icon=":material/qr_code_2:",
                key="start_patient_2fa_setup",
            ):
                st.session_state.patient_2fa_setup_active = True
                st.session_state.pending_totp_secret = generate_totp_secret()
                st.session_state.pending_totp_user_id = fresh_user["id"]
                st.rerun()
        else:
            render_totp_enrollment_panel(
                fresh_user,
                mandatory=False,
                key_prefix="patient_settings",
            )
            if st.button("Cancel setup", key="cancel_patient_2fa_setup"):
                st.session_state.patient_2fa_setup_active = False
                st.session_state.pending_totp_secret = None
                st.session_state.pending_totp_user_id = None
                st.rerun()
    else:
        st.success(
            "Two-factor authentication is currently enabled on your account.",
            icon=":material/check_circle:",
        )
        totp_state = get_user_totp_state(fresh_user["id"])
        locked, remaining_seconds = is_lockout_active(
            totp_state.get("otp_locked_until") if totp_state else None
        )
        if locked:
            st.error(
                f"OTP verification is temporarily locked due to repeated failed attempts. "
                f"Try again in {remaining_seconds} seconds."
            )

        with st.form("disable_2fa_form"):
            st.write("To disable two-factor authentication, enter your current 6-digit authenticator code.")
            disable_otp = st.text_input(
                "Current 6-digit code",
                max_chars=6,
                placeholder="123456",
                key="disable_2fa_otp",
            )
            disable_submitted = st.form_submit_button(
                "Disable 2FA",
                width="content",
                disabled=locked,
            )

        if disable_submitted:
            totp_state = get_user_totp_state(fresh_user["id"])
            locked, remaining_seconds = is_lockout_active(
                totp_state.get("otp_locked_until") if totp_state else None
            )
            if locked:
                record_event(
                    fresh_user["id"],
                    "OTP_VERIFICATION_FAILED",
                    f"Role: {fresh_user['role']} | Disable 2FA attempt during OTP lockout",
                )
                st.error(
                    f"Too many failed attempts. Please wait {remaining_seconds} seconds."
                )
                return

            if not totp_state or not totp_state.get("totp_secret_enc"):
                st.error("2FA configuration could not be loaded.")
                return

            try:
                secret = decrypt_totp_secret(totp_state["totp_secret_enc"])
            except Exception:
                st.error("Unable to verify 2FA secret.")
                return

            matched_step = find_matching_timestep(secret, disable_otp)
            if matched_step is None:
                attempts, locked_until = record_otp_failure(
                    fresh_user["id"],
                    MAX_OTP_ATTEMPTS,
                    OTP_LOCKOUT_SECONDS,
                )
                record_event(
                    fresh_user["id"],
                    "OTP_VERIFICATION_FAILED",
                    f"Role: {fresh_user['role']} | Invalid OTP while disabling 2FA ({attempts}/{MAX_OTP_ATTEMPTS})",
                )
                if locked_until:
                    st.error(
                        f"Too many failed OTP attempts. Locked for {OTP_LOCKOUT_SECONDS} seconds."
                    )
                else:
                    remaining_tries = max(0, MAX_OTP_ATTEMPTS - attempts)
                    st.error(f"Invalid 6-digit code. {remaining_tries} attempt(s) remaining.")
                return

            ok, msg = disable_user_totp(fresh_user["id"])
            if ok:
                record_event(
                    fresh_user["id"],
                    "2FA_DISABLED",
                    f"Role: {fresh_user['role']} | Optional TOTP 2FA disabled by user",
                )
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)


def render_pending_sidebar(user, stage_label):
    """Render sidebar controls for an unverified session without dashboard navigation."""
    st.sidebar.title("🏥 Blockchain EHR")
    st.sidebar.warning(f"Verification required: {stage_label}")
    st.sidebar.write(f"User: {user['full_name']}")
    st.sidebar.write(f"Role: {_role_label(user['role']).upper()}")
    if st.sidebar.button(
        "Cancel and sign out",
        key="pending_logout_btn",
        width="stretch",
    ):
        logout()


def _render_host_guide():
    st.markdown(
        "- **Host computer:** Runs this app, the SQLite database, the encryption key, and encrypted medical files. "
        "**The Host must stay powered on and online** while other users connect.\n"
        "- **Patient, Doctor, and Auditor computers:** Need only a web browser connected to the Host's private "
        "**Tailscale** network (`http://<host-tailscale-ip>:8501`).\n"
        "- **Network safety:** Do not open router ports or expose this app to the public internet. Keep `database/` and `encryption.key` only on the Host."
    )


def _render_audit_logs_tab():
    logs = get_audit_logs()
    st.metric("Total Audit Events", len(logs))
    if logs:
        st.dataframe(
            pd.DataFrame(logs),
            alt="System audit event logs",
        )
    else:
        st.info("No audit events recorded.")


def _render_ledger_tab(key_prefix="auditor"):
    if st.button("Verify Ledger", key=f"{key_prefix}_verify_ledger_btn", type="primary"):
        st.rerun()

    ledger_check = verify_audit_ledger()
    if ledger_check.get("valid"):
        st.success(f"Blockchain Ledger: VALID — {ledger_check.get('message', '')}")
    else:
        st.error(f"Blockchain Ledger: INVALID — {ledger_check.get('message', '')}")

    ledger = get_ledger()
    st.metric("Total Ledger Entries", len(ledger))
    if ledger:
        st.dataframe(
            pd.DataFrame(ledger),
            alt="Hash-linked blockchain ledger entries",
        )


def _render_record_integrity_tab(key_prefix):
    records = get_all_records()
    st.subheader("Medical Record Integrity Verification")
    if not records:
        st.info("No medical records available.")
        return

    for record in records:
        with st.container(border=True):
            st.write("Filename:", record["filename"])
            st.write("Patient ID:", record["patient_id"])
            if st.button("Verify", key=f"{key_prefix}_verify_{record['id']}"):
                if verify_record(record["id"]):
                    st.success("Integrity verified")
                else:
                    st.error("Integrity verification failed")


# ----------------------------------
# HEADER
# ----------------------------------

st.title("🏥 Blockchain-Based Electronic Health Records")
st.caption(
    "Secure Medical Records | Patient Consent | "
    "Encrypted Storage | Blockchain Audit | TOTP 2FA"
)

st.divider()

auth_stage, user = resolve_auth_context()


# ----------------------------------
# STEP 1 & 2: LOGIN AND REGISTRATION
# ----------------------------------

def _handle_role_login(expected_role, username, password):
    """Authenticate credentials and enforce server-side DB role matching."""
    if expected_role not in ROLE_DISPLAY:
        st.session_state.selected_login_role = None
        st.error("Please select a valid role.")
        return

    clean_username = (username or "").strip()
    if not clean_username or not password:
        st.warning("Please enter both username and password.")
        return

    authenticated_user, auth_status, auth_meta = authenticate_with_status(
        clean_username, password
    )

    if auth_status == "ok" and authenticated_user:
        actual_role = (authenticated_user.get("role") or "").strip().lower()
        if actual_role != expected_role:
            # Never reveal the account's actual role and never start a session.
            record_event(
                authenticated_user["id"],
                "WRONG_ROLE_LOGIN_ATTEMPT",
                f"Attempted portal: {expected_role}",
            )
            st.error("Invalid credentials for the selected role.")
            return

        record_event(
            authenticated_user["id"],
            "PASSWORD_VERIFIED",
            f"Role: {actual_role} | Password verified",
        )

        mandatory = is_2fa_mandatory(actual_role)
        has_2fa = (
            bool(authenticated_user["totp_enabled"])
            and bool(authenticated_user["totp_enrolled"])
        )
        needs_2fa = mandatory or has_2fa

        token = create_auth_session(
            authenticated_user["id"],
            otp_verified=not needs_2fa,
        )
        st.session_state.auth_token = token
        st.session_state.user = authenticated_user
        st.session_state.selected_login_role = None
        st.session_state.pending_totp_secret = None
        st.session_state.pending_totp_user_id = None
        st.session_state.mandatory_enroll_logged_for = None

        if not needs_2fa:
            record_event(
                authenticated_user["id"],
                "USER_LOGIN",
                f"Role: {actual_role} | Authenticated without optional 2FA",
            )

        st.rerun()

    elif auth_status == "locked":
        actor = auth_meta.get("user_id") or clean_username
        record_event(
            actor,
            "LOGIN_LOCKED",
            f"Account password login locked ({auth_meta.get('remaining_seconds', 0)}s remaining)",
        )
        st.error(
            f"Too many failed password attempts. Try again in {auth_meta.get('remaining_seconds', 0)} seconds."
        )

    else:
        actor = auth_meta.get("user_id") or clean_username
        attempts = auth_meta.get("attempts", 0)
        detail = (
            f"Invalid password attempt ({attempts}/{MAX_PASSWORD_ATTEMPTS})"
            if attempts
            else "Invalid username or password"
        )
        record_event(actor, "LOGIN_FAILED", detail)
        st.error("Invalid credentials for the selected role.")


def _render_patient_registration_form():
    with st.form("register_form"):
        name = st.text_input("Full Name", key="reg_name")
        new_username = st.text_input("Create Username", key="reg_username")
        new_password = st.text_input(
            "Create Password",
            type="password",
            key="reg_password",
        )
        confirm_password = st.text_input(
            "Confirm Password",
            type="password",
            key="reg_confirm_password",
        )
        register_button = st.form_submit_button(
            "Register as Patient",
            width="stretch",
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
                new_password,
            )
            if success:
                st.success(f"Registration successful! Your Patient ID is {result}")
                record_event(
                    result,
                    "PATIENT_REGISTERED",
                    "New patient account created",
                )
            else:
                st.error(result)


if auth_stage == "unauthenticated":

    if not has_user_with_role("admin"):
        st.info(
            "Host administrator account is not configured yet. "
            "Run setup_host.py on the Host computer to create the Host (admin), Doctor, and Auditor accounts."
        )

    selected_role = st.session_state.get("selected_login_role")
    if selected_role not in ROLE_DISPLAY:
        selected_role = None
        st.session_state.selected_login_role = None

    if selected_role is None:
        st.subheader("Select your role to continue")

        role_order = ("patient", "doctor", "admin", "auditor")
        for row_start in (0, 2):
            cols = st.columns(2)
            for col_idx, role_key in enumerate(role_order[row_start : row_start + 2]):
                meta = ROLE_DISPLAY[role_key]
                with cols[col_idx]:
                    with st.container(border=True, height="stretch"):
                        st.markdown(f"### {meta['icon']} {meta['label']}")
                        st.write(meta["summary"])
                        if st.button(
                            f"Continue as {meta['label']}",
                            key=f"select_role_{role_key}",
                            icon=meta["icon"],
                            type="primary",
                            width="stretch",
                        ):
                            st.session_state.selected_login_role = role_key
                            st.rerun()

        with st.expander("Remote access & host guide"):
            _render_host_guide()

    else:
        role_meta = ROLE_DISPLAY[selected_role]
        if st.button(
            "Back",
            key="back_to_role_select",
            icon=":material/arrow_back:",
        ):
            st.session_state.selected_login_role = None
            st.rerun()

        st.subheader(f"{role_meta['label']} Login")
        if selected_role == "admin":
            st.caption("Host (System Administrator) portal — mandatory TOTP 2FA applies.")
        elif selected_role in ("doctor", "auditor"):
            st.caption(
                f"{role_meta['label']} accounts are created by the Host — mandatory TOTP 2FA applies."
            )

        if selected_role == "patient":
            login_tab, register_tab = st.tabs(["Login", "Patient Registration"])
            with login_tab:
                with st.form("login_form"):
                    username = st.text_input("Username", key="login_username")
                    password = st.text_input(
                        "Password",
                        type="password",
                        key="login_password",
                    )
                    login_button = st.form_submit_button(
                        "Login as Patient",
                        width="stretch",
                        type="primary",
                    )
                if login_button:
                    _handle_role_login("patient", username, password)

            with register_tab:
                _render_patient_registration_form()
        else:
            with st.form("login_form"):
                username = st.text_input("Username", key="login_username")
                password = st.text_input(
                    "Password",
                    type="password",
                    key="login_password",
                )
                login_button = st.form_submit_button(
                    f"Login as {role_meta['label']}",
                    width="stretch",
                    type="primary",
                )
            if login_button:
                _handle_role_login(selected_role, username, password)

    st.stop()


# ----------------------------------
# STEP 3A: MANDATORY 2FA ENROLLMENT
# ----------------------------------

if auth_stage == "mandatory_enroll":
    render_pending_sidebar(user, "2FA Enrollment Required")

    if st.session_state.get("mandatory_enroll_logged_for") != user["id"]:
        record_event(
            user["id"],
            "MANDATORY_2FA_ENROLLMENT_REQUIRED",
            f"Role: {user['role']} | Mandatory 2FA enrollment required before dashboard access",
        )
        st.session_state.mandatory_enroll_logged_for = user["id"]

    st.header("🔐 Mandatory Two-Factor Authentication Setup")
    st.warning(
        f"Two-factor authentication is mandatory for the {_role_label(user['role']).upper()} role. "
        "You must complete TOTP enrollment before accessing your dashboard.",
        icon=":material/lock:",
    )

    render_totp_enrollment_panel(user, mandatory=True, key_prefix="mandatory_enroll")
    st.stop()


# ----------------------------------
# STEP 3B & 4: OTP VERIFICATION
# ----------------------------------

if auth_stage == "verify_otp":
    render_pending_sidebar(user, "OTP Verification Required")

    st.header("🔐 Two-Factor Authentication Verification")
    st.write(
        f"Enter the 6-digit verification code from your authenticator app for **{user['username']}**."
    )

    totp_state = get_user_totp_state(user["id"])
    if not totp_state or not totp_state.get("totp_secret_enc"):
        st.error("Two-factor authentication secret is missing. Please contact an administrator.")
        st.stop()

    locked, remaining_seconds = is_lockout_active(totp_state.get("otp_locked_until"))
    if locked:
        st.error(
            f"Too many failed OTP attempts. Verification is locked for {remaining_seconds} seconds."
        )

    with st.form("otp_verification_form"):
        otp_code = st.text_input(
            "6-digit authenticator code",
            max_chars=6,
            placeholder="123456",
            key="login_otp_input",
        )
        verify_button = st.form_submit_button(
            "Verify and continue",
            type="primary",
            width="stretch",
            disabled=locked,
        )

    if verify_button:
        totp_state = get_user_totp_state(user["id"])
        locked, remaining_seconds = is_lockout_active(
            totp_state.get("otp_locked_until") if totp_state else None
        )
        if locked:
            record_event(
                user["id"],
                "OTP_VERIFICATION_FAILED",
                f"Role: {user['role']} | Attempt during OTP lockout",
            )
            st.error(
                f"Too many failed OTP attempts. Try again in {remaining_seconds} seconds."
            )
            st.stop()

        try:
            secret = decrypt_totp_secret(totp_state["totp_secret_enc"])
        except Exception:
            record_event(
                user["id"],
                "OTP_VERIFICATION_FAILED",
                f"Role: {user['role']} | Failed to decrypt stored 2FA configuration",
            )
            st.error("Unable to verify authenticator configuration.")
            st.stop()

        matched_step = find_matching_timestep(secret, otp_code)
        if matched_step is None:
            attempts, locked_until = record_otp_failure(
                user["id"],
                MAX_OTP_ATTEMPTS,
                OTP_LOCKOUT_SECONDS,
            )
            record_event(
                user["id"],
                "OTP_VERIFICATION_FAILED",
                f"Role: {user['role']} | Invalid OTP attempt ({attempts}/{MAX_OTP_ATTEMPTS})",
            )
            if locked_until:
                st.error(
                    f"Too many failed OTP attempts. Verification locked for {OTP_LOCKOUT_SECONDS} seconds."
                )
            else:
                remaining_tries = max(0, MAX_OTP_ATTEMPTS - attempts)
                st.error(f"Invalid 6-digit verification code. {remaining_tries} attempt(s) remaining.")
            st.stop()

        if (
            totp_state.get("last_totp_timestep") is not None
            and int(totp_state["last_totp_timestep"]) == matched_step
        ):
            attempts, locked_until = record_otp_failure(
                user["id"],
                MAX_OTP_ATTEMPTS,
                OTP_LOCKOUT_SECONDS,
            )
            record_event(
                user["id"],
                "OTP_VERIFICATION_FAILED",
                f"Role: {user['role']} | Replayed OTP rejected ({attempts}/{MAX_OTP_ATTEMPTS})",
            )
            st.error(
                "This verification code was already used. Wait for the next 6-digit code and try again."
            )
            st.stop()

        reset_otp_failures(user["id"], used_timestep=matched_step)
        mark_auth_session_otp_verified(st.session_state.auth_token)

        record_event(
            user["id"],
            "OTP_VERIFIED",
            f"Role: {user['role']} | TOTP OTP verified",
        )
        record_event(
            user["id"],
            "USER_LOGIN",
            f"Role: {user['role']} | Authenticated session established with 2FA",
        )
        st.rerun()

    st.stop()


# ----------------------------------
# STEP 5: AUTHENTICATED USER
# ----------------------------------

if auth_stage != "authenticated" or user is None:
    st.error("Authentication required.")
    st.stop()

st.sidebar.title("🏥 Blockchain EHR")

st.sidebar.success(
    f"Logged in: {user['full_name']}"
)

st.sidebar.write(f"User ID: {user['id']}")
st.sidebar.write(f"Role: {_role_label(user['role']).upper()}")

if is_2fa_mandatory(user["role"]):
    st.sidebar.info("2FA: Enabled (Mandatory)")
elif user.get("totp_enabled"):
    st.sidebar.info("2FA: Enabled")
else:
    st.sidebar.caption("2FA: Disabled (Optional)")

if st.sidebar.button(
    "Logout",
    key="sidebar_logout_btn",
    width="stretch",
):
    logout()


def _require_role(expected_role, current_stage, current_user):
    """Enforce strict single-role access on every dashboard section."""
    if (
        current_stage != "authenticated"
        or not isinstance(current_user, dict)
        or current_user.get("role") != expected_role
    ):
        st.error(f"Access denied: {expected_role.capitalize()} session required.")
        st.stop()


def _apply_patient_consent_action(current_user, perm_row, action, new_status, audit_event):
    record = get_record(perm_row["record_id"])
    authz = authorize_permission_action(current_user, record, action, permission=perm_row)
    if not authz.get("allowed"):
        record_event(
            current_user["id"],
            "ACCESS_DENIED",
            f"Permission ID: {perm_row['id']} | {authz.get('reason', 'Unauthorized consent action')}",
        )
        st.error(authz.get("reason", "Unauthorized action."))
        return

    if update_permission(perm_row["id"], new_status, patient_id=current_user["id"]):
        record_event(
            current_user["id"],
            audit_event,
            f"Permission ID: {perm_row['id']} | Record ID: {perm_row['record_id']} | Doctor: {perm_row['doctor_id']}",
        )
        st.rerun()
    else:
        st.error(f"Unable to {action} request.")


def render_patient_dashboard(current_user):
    _require_role("patient", auth_stage, current_user)

    st.header("👤 Patient Dashboard")

    upload_page, records_page, consent_page, security_page = st.tabs(
        ["Upload Medical Record", "My Records", "Manage Consent", "Security Settings"]
    )

    with upload_page:
        st.subheader("Upload Medical Document")

        uploaded_file = st.file_uploader(
            "Choose your medical file",
            type=["pdf", "txt", "png", "jpg", "jpeg", "docx"],
        )

        if uploaded_file:
            st.write("Filename:", uploaded_file.name)
            st.write("File size:", uploaded_file.size, "bytes")

            if st.button("Encrypt and Upload"):
                try:
                    result = store_record(
                        current_user["id"],
                        uploaded_file.name,
                        uploaded_file.getvalue(),
                    )

                    record_event(
                        current_user["id"],
                        "RECORD_UPLOADED",
                        f"Record ID: {result['id']}",
                    )

                    st.success("Medical record encrypted and stored!")
                    st.write("Record ID:", result["id"])
                    st.write("SHA-256:", result["hash"])
                    st.write("Storage ID:", result["cid"])
                except Exception as e:
                    st.error(f"Upload failed: {e}")

    with records_page:
        st.subheader("My Medical Records")

        records = get_patient_records(current_user["id"])

        if records:
            st.dataframe(
                pd.DataFrame(records)[
                    ["id", "filename", "file_hash", "created_at"]
                ],
                alt="Patient uploaded medical records",
            )

            selected_record = st.selectbox(
                "Select a record to verify",
                records,
                format_func=lambda r: r["filename"] + " (" + r["id"][:8] + ")",
            )

            if st.button("Verify Record Integrity"):
                if verify_record(selected_record["id"]):
                    st.success("Record integrity verified successfully")
                else:
                    st.error("Integrity verification failed!")
        else:
            st.info("You have not uploaded any records yet.")

    with consent_page:
        st.subheader("Pending Access Requests")
        pending_requests = get_pending_requests(current_user["id"])

        if pending_requests:
            for req in pending_requests:
                doctor_label = req.get("doctor_name") or req["doctor_id"]
                with st.container(border=True):
                    st.write(f"**Record:** {req['filename']} (`{req['record_id']}`)")
                    st.write(f"**Doctor:** {doctor_label} (`{req['doctor_id']}`)")
                    st.write(f"**Requested At:** {req['created_at']}")

                    col1, col2 = st.columns(2)
                    with col1:
                        if st.button(
                            "Approve",
                            key=f"approve_{req['id']}",
                            type="primary",
                            width="stretch",
                        ):
                            _apply_patient_consent_action(
                                current_user, req, "approve", "approved", "CONSENT_APPROVED"
                            )

                    with col2:
                        if st.button(
                            "Deny",
                            key=f"deny_{req['id']}",
                            width="stretch",
                        ):
                            _apply_patient_consent_action(
                                current_user, req, "deny", "denied", "CONSENT_DENIED"
                            )
        else:
            st.info("No pending access requests.")

        st.divider()
        st.subheader("Approved / Active Access")
        active_permissions = get_active_permissions(current_user["id"])

        if active_permissions:
            for perm in active_permissions:
                doctor_label = perm.get("doctor_name") or perm["doctor_id"]
                with st.container(border=True):
                    st.write(f"**Record:** {perm['filename']} (`{perm['record_id']}`)")
                    st.write(f"**Doctor:** {doctor_label} (`{perm['doctor_id']}`)")
                    st.write(f"**Granted At:** {perm['created_at']}")

                    if st.button(
                        "Revoke",
                        key=f"revoke_{perm['id']}",
                        width="content",
                    ):
                        _apply_patient_consent_action(
                            current_user, perm, "revoke", "revoked", "CONSENT_REVOKED"
                        )
        else:
            st.info("No active approved access grants.")

    with security_page:
        render_security_settings(current_user)


def render_doctor_dashboard(current_user):
    _require_role("doctor", auth_stage, current_user)

    st.header("🩺 Doctor Dashboard")

    request_page, access_page, security_page = st.tabs(
        ["Request Patient Records", "Access & Retrieve Records", "Security Settings"]
    )

    records = get_all_records()
    permissions = get_permissions(doctor_id=current_user["id"])
    perm_by_record = {p["record_id"]: p for p in permissions}

    with request_page:
        st.subheader("Available Patient Records")

        feedback = st.session_state.pop("doctor_request_feedback", None)
        if feedback:
            level, msg = feedback
            if level == "success":
                st.success(msg)
            else:
                st.warning(msg)

        if records:
            status_rows = [
                {
                    "Record ID": r["id"],
                    "Patient ID": r["patient_id"],
                    "Filename": r["filename"],
                    "Access Status": (
                        perm_by_record[r["id"]]["status"].upper()
                        if r["id"] in perm_by_record
                        else "NOT REQUESTED"
                    ),
                }
                for r in records
            ]
            st.dataframe(
                pd.DataFrame(status_rows),
                alt="Patient records and current doctor access status",
            )

            selected = st.selectbox(
                "Choose a medical record",
                records,
                format_func=lambda r: (
                    f"{r['filename']} | Patient: {r['patient_id']} | "
                    f"Status: {perm_by_record[r['id']]['status'].upper() if r['id'] in perm_by_record else 'NOT REQUESTED'}"
                ),
                key="doctor_request_record_select",
            )

            if st.button("Request Patient Consent", key="doctor_request_btn"):
                success, message = request_access(
                    selected["id"],
                    selected["patient_id"],
                    current_user["id"],
                )

                if success:
                    record_event(
                        current_user["id"],
                        "ACCESS_REQUESTED",
                        f"Record ID: {selected['id']} | Patient: {selected['patient_id']} | {message}",
                    )
                    st.session_state.doctor_request_feedback = ("success", message)
                    st.rerun()
                else:
                    st.warning(message)
        else:
            st.info("No patient records are available.")

    with access_page:
        st.subheader("Authorize & Retrieve Medical Records")

        if records:
            selected_record_ref = st.selectbox(
                "Choose a record to authorize and retrieve",
                records,
                format_func=lambda r: (
                    f"{r['filename']} | Patient: {r['patient_id']} | "
                    f"Status: {perm_by_record[r['id']]['status'].upper() if r['id'] in perm_by_record else 'NOT REQUESTED'}"
                ),
                key="doctor_retrieve_record_select",
            )

            if st.button("Authorize and Retrieve Record", key="doctor_retrieve_btn"):
                record = get_record(selected_record_ref["id"])
                if not record:
                    st.error("Record not found.")
                else:
                    latest_permissions = get_permissions(doctor_id=current_user["id"])
                    permission = next(
                        (p for p in latest_permissions if p["record_id"] == record["id"]),
                        None,
                    )
                    perm_status = permission["status"] if permission else "not_requested"

                    # Enforce backend DB approval state before CADAC evaluation.
                    if permission is not None and not has_access(record["id"], current_user["id"]):
                        permission = {
                            **permission,
                            "status": "revoked" if permission["status"] == "approved" else permission["status"],
                        }

                    decision = evaluate_access(
                        current_user,
                        record,
                        permission,
                        {"purpose": "treatment"},
                        required_role="doctor",
                    )

                    st.write("CADAC Decision:", decision["reason"])

                    trust = calculate_trust(
                        verified=True,
                        successful_accesses=1 if decision["allowed"] else 0,
                        denied_attempts=0 if decision["allowed"] else 1,
                        suspicious_activity=0,
                    )

                    st.metric(
                        "Supplementary Trust Score",
                        f"{trust['trust_score']}/100",
                    )

                    if decision["allowed"]:
                        data = retrieve_record(
                            record["id"],
                            user=current_user,
                            permission=permission,
                            context={"purpose": "treatment"},
                            required_role="doctor",
                        )

                        if data is not None:
                            record_event(
                                current_user["id"],
                                "RECORD_RETRIEVED",
                                f"Record ID: {record['id']}",
                            )

                            st.success("Access granted!")

                            if record["filename"].lower().endswith(".txt"):
                                try:
                                    st.text_area(
                                        "Decrypted record preview",
                                        value=data.decode("utf-8", errors="replace"),
                                        height=180,
                                        disabled=True,
                                    )
                                except Exception:
                                    pass

                            st.download_button(
                                "Download Decrypted Medical Record",
                                data=data,
                                file_name=record["filename"],
                                mime="application/octet-stream",
                            )
                        else:
                            st.error("Record retrieval or integrity verification failed.")
                    else:
                        record_event(
                            current_user["id"],
                            "ACCESS_DENIED",
                            f"Record ID: {record['id']} | Status: {perm_status} | {decision['reason']}",
                        )
                        st.error(f"Access denied: {decision['reason']}")
        else:
            st.info("No medical records are available.")

    with security_page:
        render_security_settings(current_user)


def render_auditor_dashboard(current_user):
    _require_role("auditor", auth_stage, current_user)

    st.header("🔍 Auditor Dashboard")

    audit_tab, ledger_tab, records_tab, security_tab = st.tabs(
        ["Audit Logs", "Blockchain Ledger", "Record Integrity", "Security Settings"]
    )

    with audit_tab:
        _render_audit_logs_tab()

    with ledger_tab:
        _render_ledger_tab("auditor")

    with records_tab:
        _render_record_integrity_tab("auditor")

    with security_tab:
        render_security_settings(current_user)


def render_admin_dashboard(current_user):
    _require_role("admin", auth_stage, current_user)

    st.header("🖥️ Host Dashboard")
    st.caption("Manage Doctor and Auditor accounts, monitor system status, audit logs, and ledger integrity.")

    overview_tab, audit_tab, ledger_tab, records_tab, security_tab = st.tabs(
        [
            "Accounts & Status",
            "Audit Logs",
            "Blockchain Ledger",
            "Record Integrity",
            "Security Settings",
        ]
    )

    with overview_tab:
        st.subheader("Host status & user 2FA overview")
        with st.expander("Remote access & host guide"):
            _render_host_guide()

        users_overview = get_all_users_security_overview()
        patients = get_all_patients()
        all_records = get_all_records()

        m1, m2, m3 = st.columns(3)
        m1.metric("Total users", len(users_overview))
        m2.metric("Registered patients", len(patients))
        m3.metric("Stored records", len(all_records))

        st.divider()
        st.subheader("Create Doctor or Auditor Account")
        with st.form("host_create_staff_form"):
            staff_role = st.selectbox(
                "Account Role",
                ["doctor", "auditor"],
                format_func=lambda r: _role_label(r),
                key="host_staff_role",
            )
            staff_name = st.text_input("Full Name", key="host_staff_name")
            staff_username = st.text_input("Username", key="host_staff_username")
            staff_password = st.text_input(
                "Password (minimum 8 characters)",
                type="password",
                key="host_staff_password",
            )
            staff_confirm = st.text_input(
                "Confirm Password",
                type="password",
                key="host_staff_confirm",
            )
            create_staff_btn = st.form_submit_button(
                "Create Account",
                type="primary",
                width="content",
            )

        if create_staff_btn:
            _require_role("admin", auth_stage, current_user)
            if staff_role not in ("doctor", "auditor"):
                st.error("Host can only create Doctor or Auditor accounts here.")
            elif not staff_name.strip() or not staff_username.strip():
                st.error("Full name and username are required.")
            elif len(staff_password) < 8:
                st.error("Password must contain at least 8 characters.")
            elif staff_password != staff_confirm:
                st.error("Passwords do not match.")
            else:
                ok_create, res_create = create_staff_user(
                    staff_name.strip(),
                    staff_username.strip(),
                    staff_password,
                    staff_role,
                )
                if ok_create:
                    record_event(
                        current_user["id"],
                        "STAFF_ACCOUNT_CREATED",
                        f"Created {staff_role} account {res_create}",
                    )
                    st.success(
                        f"Created {_role_label(staff_role)} account ({res_create}). "
                        "They must enroll in 2FA on first login."
                    )
                    st.rerun()
                else:
                    st.error(res_create)

        st.divider()
        st.subheader("Registered Accounts & 2FA Status")
        if users_overview:
            rows = [
                {
                    "User ID": u["id"],
                    "Full Name": u["full_name"],
                    "Username": u["username"],
                    "Role": _role_label(u["role"]).upper(),
                    "2FA Policy": "Mandatory" if is_2fa_mandatory(u["role"]) else "Optional",
                    "2FA Enabled": "Yes" if u["totp_enabled"] else "No",
                    "2FA Enrolled": "Yes" if u["totp_enrolled"] else "No",
                }
                for u in users_overview
            ]
            st.dataframe(
                pd.DataFrame(rows),
                alt="User accounts and two-factor authentication status",
            )

    with audit_tab:
        _render_audit_logs_tab()

    with ledger_tab:
        _render_ledger_tab("admin")

    with records_tab:
        _render_record_integrity_tab("admin")

    with security_tab:
        render_security_settings(current_user)


# ==================================
# ROLE-LOCKED DASHBOARD ROUTING
# ==================================

if user["role"] == "patient":
    render_patient_dashboard(user)
elif user["role"] == "doctor":
    render_doctor_dashboard(user)
elif user["role"] == "auditor":
    render_auditor_dashboard(user)
elif user["role"] == "admin":
    render_admin_dashboard(user)
else:
    st.error("Unsupported user role.")


# ==================================
# FOOTER
# ==================================

st.divider()

st.caption(
    "Blockchain EHR Prototype | "
    "Encrypted Storage | Consent-Based Access | Audit Monitoring | TOTP 2FA"
)
