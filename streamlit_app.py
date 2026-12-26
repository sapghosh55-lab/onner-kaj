from datetime import datetime
import os
import shutil
import sys
import threading
import time

import pandas as pd
import streamlit as st

import backup_restore
import modules.database as db_module
from modules.agasa import agasa_optimize
from modules.ai_predictor import predict_access_risk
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
from modules.audit import (
    get_blockchain_status,
    log_event,
    verify_ledger as verify_audit_ledger,
)
from modules.cadac import authorize_permission_action, evaluate_access
from modules.database import (
    MAX_PASSWORD_ATTEMPTS,
    acknowledge_alert,
    authenticate_with_status,
    broadcast_alert,
    create_auth_session,
    create_host_on_host_machine,
    create_staff_account_as_host,
    disable_user_totp,
    ensure_user_zkp_keys,
    get_active_emergency_access,
    get_active_permissions,
    get_alerts_for_role,
    get_all_emergency_accesses,
    get_all_patients,
    get_all_records,
    get_all_users_map,
    get_all_users_security_overview,
    get_audit_logs,
    get_auth_session,
    get_database_identity,
    get_doctor_active_permissions,
    get_ledger,
    get_patient_access_history,
    get_patient_records,
    get_pending_requests,
    get_permissions,
    get_record,
    get_system_state,
    get_tamper_alerts,
    get_user_by_id,
    get_user_totp_state,
    get_user_trust_telemetry,
    grant_emergency_access,
    has_access,
    has_user_with_role,
    init_db,
    mark_auth_session_otp_verified,
    record_otp_failure,
    register_public_user,
    request_access,
    reset_otp_failures,
    reset_staff_password_as_host,
    revoke_auth_session,
    revoke_emergency_access,
    save_user_totp_enrollment,
    set_system_state,
    unlock_account_as_host,
    unlock_user_account,
    update_permission,
    update_user_notification_contacts,
    verify_ledger,
    verify_user_zkp_identity,
)
from modules.notifications import get_external_alert_status
from modules.security import is_browser_on_host_computer
from modules.storage import (
    get_storage_status,
    inspect_record_integrity,
    raise_tamper_alert_for_record,
    retrieve_record,
    run_integrity_scan,
    store_record,
    verify_record,
)
from modules.trust_engine import calculate_trust, compute_hybrid_trust


# ----------------------------------
# APPLICATION CONFIGURATION
# ----------------------------------

st.set_page_config(
    page_title="Blockchain EHR",
    page_icon="🏥",
    layout="wide",
)

init_db()


def _inject_unified_theme():
    """Apply consistent layout, colors, buttons, status labels, and mobile-friendly styles."""
    st.markdown(
        """
        <style>
        :root {
            --ehr-primary: #0f4c81;
            --ehr-primary-hover: #0b3a63;
            --ehr-border: #d9e2ec;
            --ehr-surface: #f8fafc;
        }
        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2rem;
            max-width: 1220px;
        }
        .stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
            border-radius: 8px;
            min-height: 44px;
            font-weight: 600;
            transition: background-color 0.15s ease, border-color 0.15s ease;
        }
        .stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primary"] {
            background-color: var(--ehr-primary);
            border-color: var(--ehr-primary);
            color: #ffffff;
        }
        .stButton > button[kind="primary"]:hover, .stFormSubmitButton > button[kind="primary"]:hover {
            background-color: var(--ehr-primary-hover);
            border-color: var(--ehr-primary-hover);
        }
        div[data-testid="stMetric"] {
            background-color: var(--ehr-surface);
            border: 1px solid var(--ehr-border);
            border-radius: 10px;
            padding: 0.75rem 0.9rem;
        }
        @media (max-width: 768px) {
            .block-container {
                padding-left: 0.85rem;
                padding-right: 0.85rem;
                padding-top: 1rem;
            }
            div[data-testid="stHorizontalBlock"] {
                flex-direction: column;
                gap: 0.5rem;
            }
            .stButton > button, .stDownloadButton > button {
                width: 100%;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


_inject_unified_theme()


_STATUS_BADGES = {
    "pending": "⏳ Pending",
    "approved": "✅ Approved",
    "revoked": "🚫 Revoked",
    "expired": "⌛ Expired",
    "denied": "❌ Denied",
    "verified": "🛡️ Verified",
    "tampered": "🚨 Tampered",
    "active": "✅ Active",
    "not_requested": "⚪ Not Requested",
}


def _format_status_badge(status: str | None) -> str:
    key = (status or "").strip().lower()
    return _STATUS_BADGES.get(key, f"ℹ️ {(status or 'Unknown').capitalize()}")


@st.cache_resource
def _ensure_host_integrity_scheduler():
    """Run regular integrity checks on the Host while the app server is running."""
    if "unittest" in sys.modules or os.environ.get("EHR_DISABLE_BG_MONITOR") == "1":
        return {"enabled": False}

    def _worker():
        while True:
            try:
                if db_module.DB_PATH.exists():
                    run_integrity_scan(actor_id="HOST_MONITOR", update_timestamp=True)
            except Exception:
                pass
            time.sleep(15)

    thread = threading.Thread(target=_worker, name="ehr-integrity-monitor", daemon=True)
    thread.start()
    return {"enabled": True}


_ensure_host_integrity_scheduler()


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
    st.session_state.setdefault("patient_consent_feedback", None)
    st.session_state.setdefault("pending_revoke_perm_id", None)
    st.session_state.setdefault("auditor_scan_results", None)
    st.session_state.setdefault("host_create_staff_feedback", None)
    st.session_state.setdefault("host_clear_staff_form", False)
    st.session_state.setdefault("host_manage_feedback", None)
    st.session_state.setdefault("host_pending_unlock_id", None)
    st.session_state.setdefault("host_pending_reset_payload", None)
    st.session_state.setdefault("host_clear_reset_form", False)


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
    elif not enabled:
        # Patient role: optional 2FA enrollment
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

    st.divider()
    st.subheader("External Alert Notifications (Email & SMS)")
    ext_status = get_external_alert_status()
    st.info(f"Notification backend: {ext_status['backend']}")
    st.caption(
        "Optional contact details for out-of-band CRITICAL alerts (tamper detection and emergency access). "
        "Medical file contents and secrets are never included in alerts."
    )
    with st.form(f"external_alert_contact_form_{fresh_user['id']}"):
        notify_email = st.text_input(
            "Alert Email (optional)",
            value=fresh_user.get("notification_email") or "",
            placeholder="user@example.com",
            key=f"notify_email_{fresh_user['id']}",
        )
        notify_phone = st.text_input(
            "Alert SMS Number with country code (optional)",
            value=fresh_user.get("notification_phone") or "",
            placeholder="+15551234567",
            key=f"notify_phone_{fresh_user['id']}",
        )
        save_contacts_btn = st.form_submit_button("Save Notification Preferences", width="content")

    if save_contacts_btn:
        ok_c, msg_c = update_user_notification_contacts(
            fresh_user["id"],
            email=notify_email,
            phone=notify_phone,
        )
        if ok_c:
            record_event(fresh_user["id"], "NOTIFICATION_PREFERENCES_UPDATED", "Updated alert contacts")
            st.success(msg_c)
            st.rerun()
        else:
            st.error(msg_c)

    st.divider()
    st.subheader("Zero-Knowledge Proof (Schnorr NIZK) Identity")
    pub_key = ensure_user_zkp_keys(fresh_user["id"])
    st.caption(
        "Server-assisted Schnorr Fiat-Shamir MODP-2048 identity verification "
        "(private witness protected with AES-256-GCM; move proof generation to a client wallet for hardware isolation)."
    )
    if pub_key:
        st.code(f"Public commitment prefix: {pub_key[:48]}...", language=None)
    if st.button("Verify ZKP Identity Proof", key=f"verify_zkp_btn_{fresh_user['id']}"):
        zkp_ok, zkp_reason, _ = verify_user_zkp_identity(
            fresh_user["id"],
            context=f"settings-check:{fresh_user['id']}",
        )
        if zkp_ok:
            record_event(fresh_user["id"], "ZKP_VERIFIED", "Manual ZKP identity check passed")
            st.success(zkp_reason)
        else:
            record_event(fresh_user["id"], "ZKP_FAILED", zkp_reason)
            st.error(zkp_reason)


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
        "- **Host computer:** Only the Host laptop runs `start_host.ps1` (which runs this app, the SQLite database, the encryption key, and encrypted medical files). "
        "**The Host must stay powered on and online** while other users connect.\n"
        "- **Patient, Doctor, and Auditor computers:** Run nothing locally—open `http://<host-tailscale-ip>:8501` in a browser connected to the Host's private "
        "**Tailscale** network, never `localhost`.\n"
        "- **Network safety:** Do not open router ports or expose this app to the public internet. Keep `database/` and `encryption.key` only on the Host."
    )


def _render_db_identity_sidebar(db_identity):
    """Show Host machine name, short database ID, and account count in the sidebar."""
    st.sidebar.caption(
        f"**Host:** `{db_identity['host_name']}`  \n"
        f"**Database ID:** `{db_identity['db_id']}`  \n"
        f"**Accounts:** {db_identity['account_count']}"
    )


def _preserve_filter_option(options, key):
    current = st.session_state.get(key)
    if current and current not in options:
        return [*options, current]
    return options


def _render_audit_logs_tab(key_prefix="auditor"):
    @st.fragment(run_every="5s")
    def _live_audit_logs():
        logs = get_audit_logs()
        users_map = get_all_users_map()

        st.metric("Total Audit Events", len(logs))
        if not logs:
            st.info("No audit events recorded.")
            return

        enriched = []
        for entry in logs:
            actor_id = str(entry.get("actor") or "")
            user_info = users_map.get(actor_id)
            if user_info:
                actor_label = f"{user_info['full_name']} ({actor_id})"
                actor_role = _role_label(user_info["role"])
            else:
                actor_label = actor_id
                actor_role = "System"
            ts = str(entry.get("timestamp") or "")
            enriched.append(
                {
                    "ID": entry.get("id"),
                    "Time": ts,
                    "Date": ts[:10],
                    "User": actor_label,
                    "Role": actor_role,
                    "Event": str(entry.get("event") or ""),
                    "Details": str(entry.get("details") or ""),
                    "_actor_id": actor_id,
                }
            )

        f1, f2, f3 = st.columns(3)
        with f1:
            search_text = st.text_input(
                "Search logs",
                placeholder="Search user, event, or details...",
                key=f"{key_prefix}_log_search",
            ).strip().lower()
        with f2:
            role_key = f"{key_prefix}_log_role_filter"
            role_options = _preserve_filter_option(
                ["All", *sorted({row["Role"] for row in enriched})],
                role_key,
            )
            selected_role = st.selectbox("Filter by role", role_options, key=role_key)
        with f3:
            event_key = f"{key_prefix}_log_event_filter"
            event_options = _preserve_filter_option(
                ["All", *sorted({row["Event"] for row in enriched})],
                event_key,
            )
            selected_event = st.selectbox("Filter by event", event_options, key=event_key)

        f4, f5, f6 = st.columns(3)
        with f4:
            user_key = f"{key_prefix}_log_user_filter"
            user_options = _preserve_filter_option(
                ["All", *sorted({row["User"] for row in enriched})],
                user_key,
            )
            selected_user = st.selectbox("Filter by user", user_options, key=user_key)
        dates = sorted({row["Date"] for row in enriched if row["Date"]})
        with f5:
            from_key = f"{key_prefix}_log_from_date"
            from_options = _preserve_filter_option(["All", *dates], from_key)
            start_date = st.selectbox("From date", from_options, key=from_key)
        with f6:
            to_key = f"{key_prefix}_log_to_date"
            to_options = _preserve_filter_option(["All", *dates[::-1]], to_key)
            end_date = st.selectbox("To date", to_options, key=to_key)

        filtered = []
        for row in enriched:
            if selected_role != "All" and row["Role"] != selected_role:
                continue
            if selected_event != "All" and row["Event"] != selected_event:
                continue
            if selected_user != "All" and row["User"] != selected_user:
                continue
            if start_date != "All" and row["Date"] < start_date:
                continue
            if end_date != "All" and row["Date"] > end_date:
                continue
            if search_text:
                hay = f"{row['User']} {row['Role']} {row['Event']} {row['Details']} {row['Time']}".lower()
                if search_text not in hay:
                    continue
            filtered.append({k: v for k, v in row.items() if k != "_actor_id"})

        st.caption(
            f"Showing {len(filtered)} of {len(enriched)} audit event(s). "
            "Read-only view (no medical file contents). Auto-refreshes every 5s."
        )
        filtered_df = pd.DataFrame(filtered)
        st.dataframe(
            filtered_df,
            alt="Filtered read-only system audit logs",
        )
        st.download_button(
            "Export Audit Logs (CSV)",
            data=filtered_df.to_csv(index=False).encode("utf-8"),
            file_name="audit_logs.csv",
            mime="text/csv",
            key=f"{key_prefix}_export_logs_csv_btn",
        )

    _live_audit_logs()


def _render_ledger_tab(key_prefix="auditor"):
    bc_status = get_blockchain_status()
    st.info(f"Ledger backend: {bc_status['backend']}")
    st.caption(
        "Trust limitation: SQLite and its hash-linked ledger both reside on the Host computer, so someone with full OS/admin "
        "control of the Host could rewrite both together. Hyperledger Fabric (Phase 5) distributes verification beyond a single Host."
    )

    col_btn, col_time = st.columns([1, 2])
    with col_btn:
        if st.button("Verify Ledger", key=f"{key_prefix}_verify_ledger_btn", type="primary"):
            ledger_res = verify_audit_ledger()
            set_system_state("last_ledger_check_at", datetime.now().isoformat())
            if not ledger_res.get("valid"):
                record_event(
                    st.session_state.get("user_id") or "AUDITOR",
                    "LEDGER_VERIFICATION_FAILED",
                    ledger_res.get("message", "Ledger verification failed"),
                )
            st.rerun()

    last_ledger_check = get_system_state("last_ledger_check_at") or "Not checked yet"
    with col_time:
        st.caption(f"Last ledger verification: `{last_ledger_check}`")

    @st.fragment(run_every="5s")
    def _live_ledger():
        ledger_check = verify_audit_ledger()
        label = "Hyperledger Fabric Ledger" if bc_status.get("fabric_reachable") else "SQLite Hash-Chain Ledger"
        if ledger_check.get("valid"):
            st.success(f"{_format_status_badge('verified')} | {label}: VALID — {ledger_check.get('message', '')}")
        else:
            st.error(f"{_format_status_badge('tampered')} | {label}: INVALID — {ledger_check.get('message', '')}")

        ledger = get_ledger()
        st.metric("Total Ledger Entries", len(ledger))
        if ledger:
            ledger_df = pd.DataFrame(ledger)
            st.dataframe(
                ledger_df,
                alt="Audit ledger entries",
            )
            st.download_button(
                "Export Ledger Entries (CSV)",
                data=ledger_df.to_csv(index=False).encode("utf-8"),
                file_name="audit_ledger.csv",
                mime="text/csv",
                key=f"{key_prefix}_export_ledger_csv_btn",
            )

    _live_ledger()


def _host_resource_availability() -> float:
    """Measure live Host disk availability as a bounded [0.1, 1.0] score."""
    try:
        usage = shutil.disk_usage(db_module.ROOT)
        free_ratio = usage.free / max(1, usage.total)
        return round(max(0.1, min(1.0, free_ratio * 4.0)), 3)
    except Exception:
        return 0.85


def _trigger_tamper_alert(record, actor_id, reasons=None):
    if not record:
        return
    raise_tamper_alert_for_record(
        record,
        reasons or ["Integrity verification blocked decryption."],
        actor_id=actor_id,
    )


def _run_intelligence_pipeline(
    user_id,
    *,
    purpose="treatment",
    urgency="normal",
    file_size_kb=10.0,
    integrity_verified=True,
    record_id=None,
    emit_risk_alert=False,
):
    """Run Flowchart Steps 3-4: ZKP -> Hybrid Trust -> AI Risk -> AGASA Optimization."""
    zkp_ctx = f"{purpose}:{user_id}:{record_id or 'upload'}"
    zkp_ok, zkp_reason, _ = verify_user_zkp_identity(user_id, zkp_ctx)
    record_event(
        user_id,
        "ZKP_VERIFIED" if zkp_ok else "ZKP_FAILED",
        f"Context: {purpose} | {zkp_reason}",
    )

    telemetry = get_user_trust_telemetry(user_id) or {}
    avail = _host_resource_availability()
    trust_result = compute_hybrid_trust(
        telemetry,
        zkp_verified=zkp_ok,
        purpose=purpose,
        resource_availability=avail,
        integrity_verified=integrity_verified,
    )
    ai_result = predict_access_risk(telemetry, trust_result["hybrid_trust_score"])
    storage_status = get_storage_status()
    agasa_result = agasa_optimize(
        hybrid_trust=trust_result["hybrid_trust_score"],
        urgency=urgency,
        file_size_kb=file_size_kb,
        resource_availability=avail,
        pinata_configured=storage_status["pinata_configured"],
        ai_risk_probability=ai_result["risk_probability"],
    )

    if emit_risk_alert and ai_result["risk_level"] == "HIGH":
        broadcast_alert(
            "HIGH",
            "AI_HIGH_RISK",
            ("auditor", "admin"),
            (
                f"High AI access-risk detected for user {user_id} "
                f"(probability {ai_result['risk_probability']:.2f}, Hybrid Trust {trust_result['hybrid_trust_score']}/100)."
            ),
            record_id=record_id,
            actor_id=user_id,
        )

    return {
        "zkp_ok": zkp_ok,
        "zkp_reason": zkp_reason,
        "trust": trust_result,
        "ai": ai_result,
        "agasa": agasa_result,
    }


def _render_alerts_panel(current_user):
    """Display unread automatic security/clinical alerts with acknowledgement (auto-refreshes every 5s)."""
    @st.fragment(run_every="5s")
    def _live_alerts():
        alerts = get_alerts_for_role(current_user["role"], user_id=current_user["id"])
        if not alerts:
            return

        st.subheader(f"Active Alerts ({len(alerts)})")
        for alert in alerts:
            sev = (alert.get("severity") or "MEDIUM").upper()
            with st.container(border=True):
                msg = f"[{sev} | {alert['category']}] {alert['message']} ({alert['created_at']})"
                if sev == "CRITICAL":
                    st.error(msg)
                else:
                    st.warning(msg)
                if st.button("Acknowledge", key=f"ack_alert_{current_user['role']}_{alert['id']}"):
                    if acknowledge_alert(alert["id"], current_user["id"], current_user["role"]):
                        record_event(
                            current_user["id"],
                            "ALERT_ACKNOWLEDGED",
                            f"Alert ID: {alert['id']} | Category: {alert['category']}",
                        )
                        st.rerun()

    _live_alerts()


def _render_emergency_audit_section(current_user, *, patient_only=False):
    st.subheader("Emergency Break-Glass Access Trail")
    entries = get_all_emergency_accesses(
        patient_id=current_user["id"] if patient_only else None
    )
    if not entries:
        st.info("No emergency break-glass access events recorded.")
        return

    for entry in entries:
        with st.container(border=True):
            st.write(
                f"**Record:** {entry['filename']} (`{entry['record_id']}`) | "
                f"**Doctor:** {entry.get('doctor_name') or entry['doctor_id']} (`{entry['doctor_id']}`)"
            )
            st.write(
                f"**Status:** {entry['effective_status'].upper()} | "
                f"**Expires:** {entry['expires_at']}"
            )
            st.write(f"**Clinical Reason:** {entry['reason']}")
            if entry["effective_status"] == "active" and current_user["role"] in ("patient", "admin"):
                if st.button(
                    "Revoke Emergency Access",
                    key=f"revoke_emg_{current_user['role']}_{entry['id']}",
                ):
                    if revoke_emergency_access(entry["id"], current_user["id"], current_user["role"]):
                        record_event(
                            current_user["id"],
                            "EMERGENCY_ACCESS_REVOKED",
                            f"Emergency ID: {entry['id']} | Record ID: {entry['record_id']}",
                        )
                        st.rerun()


def _render_record_integrity_tab(key_prefix, actor_id="SYSTEM"):
    st.subheader("Medical Record Integrity Verification")
    st.caption(
        "Compares stored encrypted files, database metadata, and hash-linked ledger commitments without exposing medical file contents."
    )

    c_btn, c_time = st.columns([1, 2])
    with c_btn:
        if st.button("Verify All Records", key=f"{key_prefix}_verify_all_records_btn", type="primary"):
            scan = run_integrity_scan(actor_id=actor_id, update_timestamp=True)
            st.session_state.auditor_scan_results = scan
            st.rerun()
    last_check = get_system_state("last_records_check_at") or "Not checked yet"
    with c_time:
        st.caption(f"Last all-records check: `{last_check}`")

    scan_data = st.session_state.get("auditor_scan_results") or run_integrity_scan(
        actor_id=actor_id,
        update_timestamp=False,
    )
    rows = scan_data.get("results", [])

    if rows:
        export_rows = [
            {
                "Record ID": r["record_id"],
                "Filename": r["filename"],
                "Patient": f"{r['patient_name']} ({r['patient_id']})",
                "Record Type": r["record_type"],
                "Status": _format_status_badge(r["status"]),
                "Details": r["summary"],
                "Checked At": r["checked_at"],
            }
            for r in rows
        ]
        results_df = pd.DataFrame(export_rows)
        st.dataframe(
            results_df,
            alt="Integrity verification results across all stored medical records",
        )
        st.download_button(
            "Export Check Results (CSV)",
            data=results_df.to_csv(index=False).encode("utf-8"),
            file_name="integrity_check_results.csv",
            mime="text/csv",
            key=f"{key_prefix}_export_integrity_csv_btn",
        )
    else:
        st.info("No medical records available.")

    st.divider()
    records = get_all_records()
    users_map = get_all_users_map()
    if records:
        st.subheader("Per-Record Verification")
        for record in records:
            p_name = users_map.get(record["patient_id"], {}).get("full_name") or record["patient_id"]
            with st.container(border=True):
                st.write(
                    f"**File:** {record['filename']} (`{record['id']}`) | "
                    f"**Patient:** {p_name} (`{record['patient_id']}`)"
                )
                if st.button("Verify", key=f"{key_prefix}_verify_{record['id']}"):
                    integrity = inspect_record_integrity(record["id"])
                    if integrity["valid"]:
                        st.success(f"{_format_status_badge('verified')} | {integrity['summary']}")
                    else:
                        _trigger_tamper_alert(record, actor_id, reasons=integrity["reasons"])
                        st.error(
                            f"{_format_status_badge('tampered')} | {integrity['summary']} "
                            "(automatic tamper alert raised)"
                        )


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
db_identity = get_database_identity()
_render_db_identity_sidebar(db_identity)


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
            broadcast_alert(
                "HIGH",
                "WRONG_ROLE_LOGIN",
                ("auditor", "admin"),
                f"Wrong-role login attempt for account {authenticated_user['id']} on {expected_role} portal.",
                actor_id=authenticated_user["id"],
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
        broadcast_alert(
            "HIGH",
            "PASSWORD_LOCKOUT",
            ("auditor", "admin"),
            f"Account {actor} temporarily locked after repeated failed password attempts.",
            actor_id=str(actor),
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


def _render_role_registration_form(role_key):
    """Render public self-registration for Patient accounts only."""
    if role_key != "patient":
        st.error(
            "Public registration is allowed for Patient accounts only. "
            "Doctor and Auditor accounts must be created by a logged-in Host."
        )
        return

    role_label = _role_label(role_key)

    with st.form("register_form"):
        name = st.text_input("Full Name", key="reg_name")
        new_username = st.text_input("Create Username", key="reg_username")
        new_password = st.text_input(
            "Create Password (minimum 8 characters)",
            type="password",
            key="reg_password",
        )
        confirm_password = st.text_input(
            "Confirm Password",
            type="password",
            key="reg_confirm_password",
        )
        register_button = st.form_submit_button(
            f"Register as {role_label}",
            type="primary",
            width="stretch",
        )

    if register_button:
        if not name.strip() or not new_username.strip():
            st.error("Please fill all required fields.")
        elif len(new_password) < 8:
            st.error("Password must contain at least 8 characters.")
        elif new_password != confirm_password:
            st.error("Passwords do not match.")
        else:
            success, result = register_public_user(
                name.strip(),
                new_username.strip(),
                new_password,
                role=role_key,
            )

            if success:
                record_event(result, "PATIENT_REGISTERED", "New patient account registered")
                st.success(
                    f"Registration successful! Your Patient ID is `{result}`. "
                    "Switch to the **Login** tab to sign in."
                )
            else:
                st.error(result)


if auth_stage == "unauthenticated":

    st.info(
        f"**Connected Server** — Host: `{db_identity['host_name']}` | "
        f"Database ID: `{db_identity['db_id']}` | "
        f"Accounts: **{db_identity['account_count']}**"
    )

    if not db_identity["has_host"]:
        st.warning(
            "This computer has an empty database. If you are not the Host, close this app and open the Host's URL."
        )
        st.info(
            "Host administrator account is not configured yet. "
            "On the Host computer, select Host below and use Create First Host Account (or run setup_host.py on the Host)."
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

        st.subheader(f"{role_meta['label']} Portal")
        if is_2fa_mandatory(selected_role):
            st.caption(
                f"{role_meta['label']} accounts require mandatory TOTP 2FA on first login."
            )
        else:
            st.caption("Sign in to your Patient account or register a new Patient account.")

        def _render_login_form():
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

        if selected_role == "patient":
            login_tab, register_tab = st.tabs(["Login", "Patient Registration"])
            with login_tab:
                _render_login_form()
            with register_tab:
                _render_role_registration_form(selected_role)
        elif selected_role == "admin":
            is_host_browser, host_reason, _ = is_browser_on_host_computer()
            host_exists = db_identity["has_host"]
            if is_host_browser:
                host_tab_label = (
                    "Create a new Host account"
                    if host_exists
                    else "Create First Host Account"
                )
                login_tab, create_host_tab = st.tabs(["Login", host_tab_label])
                with login_tab:
                    _render_login_form()
                with create_host_tab:
                    if host_exists:
                        st.caption(
                            "Forgot your Host password? Because this browser is on the Host computer itself, "
                            "you can create a new Host account here. Mandatory TOTP 2FA setup will run on first login."
                        )
                    else:
                        st.caption(
                            "No Host account exists yet. Create the first Host account from the Host computer. "
                            "Mandatory TOTP 2FA setup will run on first login."
                        )

                    with st.form("create_host_account_form"):
                        h_name = st.text_input("Full Name", key="host_reg_name")
                        h_user = st.text_input("Username", key="host_reg_username")
                        h_pwd = st.text_input(
                            "Password (minimum 8 characters)",
                            type="password",
                            key="host_reg_password",
                        )
                        h_confirm = st.text_input(
                            "Confirm Password",
                            type="password",
                            key="host_reg_confirm_password",
                        )
                        create_host_btn = st.form_submit_button(
                            host_tab_label,
                            type="primary",
                            width="stretch",
                        )

                    if create_host_btn:
                        ok_host, res_host, meta_host = create_host_on_host_machine(
                            h_name,
                            h_user,
                            h_pwd,
                            h_confirm,
                        )
                        if ok_host:
                            record_event(
                                res_host,
                                "HOST_ACCOUNT_CREATED",
                                f"Role: admin | {host_tab_label} on Host computer (User ID: {res_host})",
                            )
                            st.success(
                                f"Host account created! Your Host ID is `{res_host}`. "
                                "Switch to the **Login** tab to sign in and complete mandatory 2FA setup."
                            )
                        else:
                            if meta_host.get("status") == "refused_remote":
                                record_event(
                                    h_user.strip() or "REMOTE_CLIENT",
                                    "UNAUTHORIZED_HOST_REGISTRATION_ATTEMPT",
                                    meta_host.get("reason") or "Remote Host creation refused",
                                )
                            st.error(res_host)
            else:
                _render_login_form()
                st.info(
                    f"Public registration is disabled for Host accounts ({host_reason}). "
                    "Only a browser running directly on the Host computer—or a logged-in Host on the Host Dashboard—can create a Host account."
                )
        else:
            _render_login_form()
            st.info(
                f"Public registration is disabled for {role_meta['label']} accounts. "
                "Only a logged-in Host can create Doctor and Auditor accounts."
            )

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
                broadcast_alert(
                    "HIGH",
                    "OTP_LOCKOUT",
                    ("auditor", "admin"),
                    f"Account {user['id']} locked after repeated failed 2FA OTP attempts.",
                    actor_id=user["id"],
                )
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


ACCESS_DURATION_OPTIONS = [1, 6, 24, 72, 168]


def _format_duration_hours(hours):
    if hours == 1:
        return "1 hour"
    if hours < 24:
        return f"{hours} hours"
    days = hours // 24
    return f"{hours} hours ({days} day{'s' if days > 1 else ''})"


def _apply_patient_consent_action(
    current_user,
    perm_row,
    action,
    new_status,
    audit_event,
    duration_hours=None,
):
    record = get_record(perm_row["record_id"])
    authz = authorize_permission_action(current_user, record, action, permission=perm_row)
    if not authz.get("allowed"):
        record_event(
            current_user["id"],
            "ACCESS_DENIED",
            f"Permission ID: {perm_row['id']} | {authz.get('reason', 'Unauthorized consent action')}",
        )
        st.session_state.patient_consent_feedback = (
            "error",
            authz.get("reason", "Unauthorized action."),
        )
        st.rerun()
        return

    if update_permission(
        perm_row["id"],
        new_status,
        patient_id=current_user["id"],
        duration_hours=duration_hours,
    ):
        duration_note = (
            f" | Duration: {int(duration_hours)}h"
            if new_status == "approved" and duration_hours is not None
            else ""
        )
        record_event(
            current_user["id"],
            audit_event,
            (
                f"Permission ID: {perm_row['id']} | Record ID: {perm_row['record_id']} | "
                f"Doctor: {perm_row['doctor_id']}{duration_note}"
            ),
        )
        doctor_label = perm_row.get("doctor_name") or perm_row["doctor_id"]
        st.session_state.pending_revoke_perm_id = None
        st.session_state.patient_consent_feedback = (
            "success",
            f"{_format_status_badge(new_status)} — Updated consent for {doctor_label} ({perm_row['doctor_id']}) on {perm_row['filename']}.",
        )
        st.rerun()
    else:
        st.session_state.patient_consent_feedback = ("error", f"Unable to {action} request.")
        st.rerun()


def render_patient_dashboard(current_user):
    _require_role("patient", auth_stage, current_user)

    st.header("👤 Patient Dashboard")
    _render_alerts_panel(current_user)

    @st.fragment(run_every="5s")
    def _patient_live_banner():
        pending_banner_requests = get_pending_requests(current_user["id"])
        if pending_banner_requests:
            st.info(
                f"⏳ You have {len(pending_banner_requests)} pending doctor access request(s) for checkup. "
                "Open the **Manage Consent** tab below to **Accept (Approve)** or **Deny**."
            )

    _patient_live_banner()

    upload_page, records_page, consent_page, history_page, security_page = st.tabs(
        [
            "Upload Medical Record",
            "My Records",
            "Manage Consent",
            "Access History",
            "Security Settings",
        ]
    )

    with upload_page:
        st.subheader("Upload Medical Document")

        record_type = st.selectbox(
            "Record Type",
            ["General", "Blood Test", "Prescription", "Diagnostic Report", "Imaging"],
            key="patient_upload_record_type",
        )
        urgency = st.selectbox(
            "Upload Urgency",
            ["Normal", "High", "Emergency"],
            key="patient_upload_urgency",
        )
        uploaded_file = st.file_uploader(
            "Choose your medical file",
            type=["pdf", "txt", "csv", "png", "jpg", "jpeg", "docx"],
        )

        if uploaded_file:
            file_size_kb = round(uploaded_file.size / 1024, 2)
            st.write("Filename:", uploaded_file.name)
            st.write("Record type:", record_type)
            st.write("File size:", uploaded_file.size, "bytes")

            if st.button("Encrypt and Upload", type="primary"):
                try:
                    intel = _run_intelligence_pipeline(
                        current_user["id"],
                        purpose="treatment",
                        urgency=urgency.lower(),
                        file_size_kb=file_size_kb,
                        integrity_verified=True,
                    )
                    result = store_record(
                        current_user["id"],
                        uploaded_file.name,
                        uploaded_file.getvalue(),
                        record_type=record_type,
                        log_ledger=True,
                    )

                    st.success(result.get("status", "Medical record encrypted and stored!"))
                    st.write("Record ID:", result["id"])
                    st.write("File SHA-256:", result["hash"])
                    st.write("Encrypted File SHA-256:", result["encrypted_hash"])
                    st.write("CID / Storage ID:", result["cid"])
                    st.caption(
                        f"Hybrid Trust: {intel['trust']['hybrid_trust_score']}/100 ({intel['trust']['trust_level']}) | "
                        f"AGASA Strategy: {intel['agasa']['recommended_label']} (Fitness {intel['agasa']['fitness_score']}/100)"
                    )
                    st.info(
                        "Your uploaded medical report and ledger hashes are saved and visible in the Doctor Portal for checkup requests."
                    )
                except Exception as e:
                    st.error(f"Upload failed: {e}")

    with records_page:
        st.subheader("My Medical Records")

        records = get_patient_records(current_user["id"])

        if records:
            record_rows = []
            for r in records:
                integrity = inspect_record_integrity(r["id"])
                record_rows.append(
                    {
                        "Record ID": r["id"],
                        "Filename": r["filename"],
                        "Record Type": r.get("record_type") or "General",
                        "Integrity": _format_status_badge(integrity["status"]),
                        "CID / Storage": r["cid"],
                        "Uploaded At": r["created_at"],
                    }
                )
            st.dataframe(
                pd.DataFrame(record_rows),
                alt="Patient uploaded medical records with integrity status",
            )

            selected_record = st.selectbox(
                "Select a record",
                records,
                format_func=lambda r: f"{r['filename']} ({r.get('record_type') or 'General'} | {r['id'][:8]})",
                key="patient_record_select",
            )

            col_v, col_d = st.columns(2)
            with col_v:
                if st.button("Verify Record Integrity", key="patient_verify_record_btn"):
                    integrity = inspect_record_integrity(selected_record["id"])
                    if integrity["valid"]:
                        st.success(f"{_format_status_badge('verified')} | {integrity['summary']}")
                    else:
                        _trigger_tamper_alert(
                            selected_record,
                            current_user["id"],
                            reasons=integrity["reasons"],
                        )
                        st.error(
                            f"{_format_status_badge('tampered')} | Integrity verification failed: {integrity['summary']}"
                        )

            with col_d:
                if st.button("View & Download Own Record", key="patient_open_record_btn", type="primary"):
                    integrity = inspect_record_integrity(selected_record["id"])
                    if not integrity["valid"]:
                        _trigger_tamper_alert(
                            selected_record,
                            current_user["id"],
                            reasons=integrity["reasons"],
                        )
                        st.error(
                            f"{_format_status_badge('tampered')} | Viewing and download blocked: {integrity['summary']}"
                        )
                    else:
                        data = retrieve_record(
                            selected_record["id"],
                            user=current_user,
                            required_role="patient",
                        )
                        if data is None:
                            _trigger_tamper_alert(selected_record, current_user["id"])
                            st.error("Unable to decrypt record or integrity check failed.")
                        else:
                            record_event(
                                current_user["id"],
                                "RECORD_RETRIEVED",
                                f"Record ID: {selected_record['id']} | File: {selected_record['filename']}",
                            )
                            st.success(f"{_format_status_badge('verified')} | Record decrypted and integrity verified.")
                            if selected_record["filename"].lower().endswith((".txt", ".csv")):
                                st.text_area(
                                    "Decrypted record preview",
                                    value=data.decode("utf-8", errors="replace"),
                                    height=180,
                                    disabled=True,
                                )
                            st.download_button(
                                "Download My Medical Record",
                                data=data,
                                file_name=selected_record["filename"],
                                mime="application/octet-stream",
                                key=f"patient_dl_{selected_record['id']}",
                            )
        else:
            st.info("You have not uploaded any records yet.")

    with consent_page:
        consent_feedback = st.session_state.pop("patient_consent_feedback", None)
        if consent_feedback:
            level, msg = consent_feedback
            if level == "success":
                st.success(msg)
            else:
                st.error(msg)

        @st.fragment(run_every="5s")
        def _patient_live_consent_section():
            col_c_hdr, col_c_ref = st.columns([3, 1])
            with col_c_hdr:
                st.subheader("Pending Doctor Access Requests")
            with col_c_ref:
                if st.button("Refresh Requests", key="patient_refresh_consent_btn", width="stretch"):
                    st.rerun()

            patient_record_types = {
                r["id"]: (r.get("record_type") or "General")
                for r in get_patient_records(current_user["id"])
            }
            pending_requests = get_pending_requests(current_user["id"])

            if pending_requests:
                for req in pending_requests:
                    doctor_label = req.get("doctor_name") or req["doctor_id"]
                    rec_type = patient_record_types.get(req["record_id"], "General")
                    with st.container(border=True):
                        st.write(f"**Status:** {_format_status_badge('pending')}")
                        st.write(f"**Record:** {req['filename']} ({rec_type}) (`{req['record_id']}`)")
                        st.write(f"**Doctor:** {doctor_label} (`{req['doctor_id']}`)")
                        st.write(f"**Requested At:** {req['created_at']}")

                        duration_hours = st.selectbox(
                            "Access duration if approved",
                            ACCESS_DURATION_OPTIONS,
                            index=ACCESS_DURATION_OPTIONS.index(24),
                            format_func=_format_duration_hours,
                            key=f"duration_{req['id']}",
                        )

                        col1, col2 = st.columns(2)
                        with col1:
                            if st.button(
                                "Accept (Approve)",
                                key=f"approve_{req['id']}",
                                type="primary",
                                width="stretch",
                            ):
                                _apply_patient_consent_action(
                                    current_user,
                                    req,
                                    "approve",
                                    "approved",
                                    "CONSENT_APPROVED",
                                    duration_hours=duration_hours,
                                )

                        with col2:
                            if st.button(
                                "Deny",
                                key=f"deny_{req['id']}",
                                width="stretch",
                            ):
                                _apply_patient_consent_action(
                                    current_user,
                                    req,
                                    "deny",
                                    "denied",
                                    "CONSENT_DENIED",
                                )
            else:
                st.info("No pending doctor access requests.")

            st.divider()
            st.subheader("Approved / Active Doctor Access")
            active_permissions = get_active_permissions(current_user["id"])

            if active_permissions:
                for perm in active_permissions:
                    doctor_label = perm.get("doctor_name") or perm["doctor_id"]
                    rec_type = patient_record_types.get(perm["record_id"], "General")
                    expiry_text = perm.get("expires_at") or "No expiration set"
                    with st.container(border=True):
                        st.write(f"**Status:** {_format_status_badge('approved')}")
                        st.write(f"**Record:** {perm['filename']} ({rec_type}) (`{perm['record_id']}`)")
                        st.write(f"**Doctor:** {doctor_label} (`{perm['doctor_id']}`)")
                        st.write(f"**Expires At:** {expiry_text}")

                        if st.session_state.get("pending_revoke_perm_id") == perm["id"]:
                            st.warning(
                                f"Confirm revocation for **{doctor_label} (`{perm['doctor_id']}`)** on **{perm['filename']}**?"
                            )
                            rc1, rc2 = st.columns(2)
                            with rc1:
                                if st.button(
                                    "Confirm Revoke",
                                    key=f"confirm_revoke_{perm['id']}",
                                    type="primary",
                                    width="stretch",
                                ):
                                    _apply_patient_consent_action(
                                        current_user, perm, "revoke", "revoked", "CONSENT_REVOKED"
                                    )
                            with rc2:
                                if st.button(
                                    "Cancel",
                                    key=f"cancel_revoke_{perm['id']}",
                                    width="stretch",
                                ):
                                    st.session_state.pending_revoke_perm_id = None
                                    st.rerun()
                        elif st.button(
                            "Revoke Doctor Access",
                            key=f"revoke_{perm['id']}",
                            width="content",
                        ):
                            st.session_state.pending_revoke_perm_id = perm["id"]
                            st.rerun()
            else:
                st.info("No active approved access grants.")

            past_permissions = [
                p
                for p in get_permissions(patient_id=current_user["id"])
                if p.get("effective_status") in ("denied", "revoked", "expired")
            ]
            if past_permissions:
                with st.expander("Denied, Revoked & Expired Doctor Requests"):
                    past_rows = [
                        {
                            "Doctor": f"{p.get('doctor_name') or p['doctor_id']} ({p['doctor_id']})",
                            "Record": p["filename"],
                            "Status": _format_status_badge(p["effective_status"]),
                            "Requested At": p["created_at"],
                            "Expires At": p.get("expires_at") or "-",
                        }
                        for p in past_permissions
                    ]
                    st.dataframe(
                        pd.DataFrame(past_rows),
                        alt="Previously denied, revoked, or expired doctor access requests",
                    )

            st.divider()
            _render_emergency_audit_section(current_user, patient_only=True)

        _patient_live_consent_section()

    with history_page:
        st.subheader("Who Accessed My Records")
        history = get_patient_access_history(current_user["id"])
        if history:
            rows = [
                {
                    "Time": item["timestamp"],
                    "User": f"{item['actor_name']} ({item['actor']})",
                    "Role": item["actor_role"],
                    "Event": item["event"],
                    "Record": f"{item['filename']} ({item['record_id'][:8]})",
                    "Details": item["details"],
                }
                for item in history
            ]
            st.dataframe(
                pd.DataFrame(rows),
                alt="History of who accessed or requested the patient's medical records",
            )
        else:
            st.info("No access or consent events recorded for your records yet.")

    with security_page:
        render_security_settings(current_user)


def render_doctor_dashboard(current_user):
    _require_role("doctor", auth_stage, current_user)

    st.header("🩺 Doctor Dashboard")
    _render_alerts_panel(current_user)

    request_page, access_page, emergency_page, security_page = st.tabs(
        ["Request Patient Records", "Approved Records", "Emergency Access", "Security Settings"]
    )

    with request_page:
        feedback = st.session_state.pop("doctor_request_feedback", None)
        if feedback:
            level, msg = feedback
            if level == "success":
                st.success(msg)
            else:
                st.warning(msg)

        checkup_note = st.text_input(
            "Checkup / access reason",
            value="Medical checkup & report review",
            key="doctor_request_reason",
        )

        @st.fragment(run_every="5s")
        def _doctor_live_requests_fragment():
            records = get_all_records()
            patient_name_by_id = {p["id"]: p["full_name"] for p in get_all_patients()}
            permissions = get_permissions(doctor_id=current_user["id"])
            perm_by_record = {p["record_id"]: p for p in permissions}

            col_d_hdr, col_d_ref = st.columns([3, 1])
            with col_d_hdr:
                st.subheader("Available Patient Medical Reports")
            with col_d_ref:
                if st.button("Refresh Patient Records", key="doctor_refresh_records_btn", width="stretch"):
                    st.rerun()

            if records:
                status_rows = [
                    {
                        "Patient": f"{patient_name_by_id.get(r['patient_id'], 'Patient')} ({r['patient_id']})",
                        "Filename": r["filename"],
                        "Record Type": r.get("record_type") or "General",
                        "Uploaded At": r.get("created_at") or "-",
                        "Access Status": _format_status_badge(
                            perm_by_record[r["id"]]["effective_status"]
                            if r["id"] in perm_by_record
                            else "not_requested"
                        ),
                        "Expires At": (
                            perm_by_record[r["id"]].get("expires_at") or "-"
                            if r["id"] in perm_by_record
                            else "-"
                        ),
                        "Record ID": r["id"],
                    }
                    for r in records
                ]
                st.dataframe(
                    pd.DataFrame(status_rows),
                    alt="Patient medical reports and current doctor access status",
                )

                selected = st.selectbox(
                    "Choose a patient report to request checkup access",
                    records,
                    format_func=lambda r: (
                        f"{r['filename']} ({r.get('record_type') or 'General'}) | "
                        f"Patient: {patient_name_by_id.get(r['patient_id'], 'Patient')} ({r['patient_id']}) | "
                        f"{_format_status_badge(perm_by_record[r['id']]['effective_status'] if r['id'] in perm_by_record else 'not_requested')}"
                    ),
                    key="doctor_request_record_select",
                )

                if st.button(
                    "Send Access Request for Checkup",
                    key="doctor_request_btn",
                    type="primary",
                ):
                    success, message = request_access(
                        selected["id"],
                        selected["patient_id"],
                        current_user["id"],
                    )

                    if success:
                        reason_text = (st.session_state.get("doctor_request_reason") or checkup_note).strip() or "Medical checkup"
                        record_event(
                            current_user["id"],
                            "ACCESS_REQUESTED",
                            (
                                f"Record ID: {selected['id']} | Patient: {selected['patient_id']} | "
                                f"Reason: {reason_text} | {message}"
                            ),
                        )
                        st.session_state.doctor_request_feedback = ("success", message)
                        st.rerun()
                    else:
                        st.warning(message)

                if permissions:
                    st.divider()
                    st.subheader("My Sent Access Requests")
                    sent_rows = [
                        {
                            "Patient": f"{patient_name_by_id.get(p['owner_patient_id'], 'Patient')} ({p['owner_patient_id']})",
                            "Report": p["filename"],
                            "Status": _format_status_badge(p["effective_status"]),
                            "Requested At": p["created_at"],
                            "Expires At": p.get("expires_at") or "-",
                        }
                        for p in permissions
                    ]
                    st.dataframe(
                        pd.DataFrame(sent_rows),
                        alt="Doctor access requests and patient approval or revocation status",
                    )
            else:
                st.info("No patient medical reports are available yet. Ask a patient to register and upload a report, then click Refresh.")

        _doctor_live_requests_fragment()

    with access_page:
        @st.fragment(run_every="5s")
        def _doctor_live_approved_fragment():
            patient_name_by_id = {p["id"]: p["full_name"] for p in get_all_patients()}
            active_permissions = get_doctor_active_permissions(current_user["id"])

            col_a_hdr, col_a_ref = st.columns([3, 1])
            with col_a_hdr:
                st.subheader("Approved & Non-Expired Medical Records")
            with col_a_ref:
                if st.button("Refresh Approved Records", key="doctor_refresh_approved_btn", width="stretch"):
                    st.rerun()
            st.caption("Only records with active, non-expired patient approval and verified integrity can be viewed or decrypted.")

            if active_permissions:
                selected_perm = st.selectbox(
                    "Choose an approved record",
                    active_permissions,
                    format_func=lambda p: (
                        f"{p['filename']} | Patient: {patient_name_by_id.get(p['owner_patient_id'], 'Patient')} "
                        f"({p['owner_patient_id']}) | {_format_status_badge('approved')} | Expires: {p.get('expires_at') or 'No expiry'}"
                    ),
                    key="doctor_retrieve_record_select",
                )

                if st.button("Authorize and Retrieve Record", key="doctor_retrieve_btn", type="primary"):
                    record = get_record(selected_perm["record_id"])
                    if not record:
                        st.error("Record not found.")
                    else:
                        latest_permissions = get_permissions(doctor_id=current_user["id"])
                        permission = next(
                            (p for p in latest_permissions if p["record_id"] == record["id"]),
                            None,
                        )
                        perm_status = (
                            permission["effective_status"] if permission else "not_requested"
                        )

                        # Enforce backend DB approval & expiration state before CADAC evaluation.
                        if permission is not None and not has_access(record["id"], current_user["id"]):
                            permission = {
                                **permission,
                                "status": (
                                    "revoked"
                                    if permission["status"] == "approved" and not permission["is_expired"]
                                    else permission["status"]
                                ),
                            }

                        integrity = inspect_record_integrity(record["id"])
                        intel = _run_intelligence_pipeline(
                            current_user["id"],
                            purpose="treatment",
                            urgency="normal",
                            integrity_verified=integrity["valid"],
                            record_id=record["id"],
                            emit_risk_alert=True,
                        )

                        decision = evaluate_access(
                            current_user,
                            record,
                            permission,
                            {"purpose": "treatment"},
                            required_role="doctor",
                        )

                        st.write("ZKP Identity:", intel["zkp_reason"])
                        st.write("CADAC Decision:", decision["reason"])

                        t1, t2, t3 = st.columns(3)
                        t1.metric(
                            "Hybrid Trust Score",
                            f"{intel['trust']['hybrid_trust_score']}/100 ({intel['trust']['trust_level']})",
                        )
                        t2.metric(
                            "AI Risk Prediction",
                            f"{intel['ai']['risk_level']} ({intel['ai']['risk_probability']:.2f})",
                        )
                        t3.metric(
                            "AGASA Fitness",
                            f"{intel['agasa']['fitness_score']}/100",
                        )
                        st.caption(
                            f"Direct Trust: {intel['trust']['direct_trust']} | Indirect Trust: {intel['trust']['indirect_trust']} | "
                            f"{intel['ai']['model_note']}"
                        )

                        if not integrity["valid"]:
                            _trigger_tamper_alert(record, current_user["id"], reasons=integrity["reasons"])
                            st.error(
                                f"{_format_status_badge('tampered')} | Viewing and download blocked: {integrity['summary']}"
                            )
                        elif decision["allowed"] and intel["zkp_ok"]:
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
                                    f"Record ID: {record['id']} | Patient ID: {record['patient_id']} | File: {record['filename']}",
                                )

                                st.success(f"{_format_status_badge('verified')} | Access granted!")

                                if record["filename"].lower().endswith((".txt", ".csv")):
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
                                _trigger_tamper_alert(record, current_user["id"])
                                st.error("Record retrieval or integrity verification failed.")
                        else:
                            reason_text = decision["reason"] if not decision["allowed"] else intel["zkp_reason"]
                            record_event(
                                current_user["id"],
                                "ACCESS_DENIED",
                                f"Record ID: {record['id']} | Status: {perm_status} | {reason_text}",
                            )
                            st.error(f"Access denied: {reason_text}")
            else:
                st.info("No active approved (non-expired) medical records are available.")

        _doctor_live_approved_fragment()

    with emergency_page:
        st.subheader("Emergency Break-Glass Access")
        st.warning(
            "Break-glass access bypasses prior patient consent for 1 hour only, is permanently logged, "
            "and triggers an immediate CRITICAL alert to the Patient, Auditor, and Host."
        )

        emg_records = get_all_records()
        emg_patient_names = {p["id"]: p["full_name"] for p in get_all_patients()}
        if emg_records:
            emg_target = st.selectbox(
                "Select patient record for emergency access",
                emg_records,
                format_func=lambda r: (
                    f"{r['filename']} | Patient: {emg_patient_names.get(r['patient_id'], 'Patient')} "
                    f"({r['patient_id']}) ({r['id'][:8]})"
                ),
                key="doctor_emg_record_select",
            )
            emg_reason = st.text_area(
                "Mandatory clinical emergency justification (minimum 10 characters)",
                key="doctor_emg_reason",
            )
            if st.button("Activate Emergency Access & Retrieve", key="doctor_emg_btn", type="primary"):
                ok_emg, emg_res = grant_emergency_access(
                    emg_target["id"],
                    current_user["id"],
                    emg_reason,
                    duration_hours=1,
                )
                if not ok_emg:
                    st.error(emg_res)
                else:
                    record = get_record(emg_target["id"])
                    emg_perm = get_active_emergency_access(record["id"], current_user["id"])
                    emg_perm_payload = {
                        **(emg_perm or {}),
                        "emergency_access": True,
                    }
                    integrity = inspect_record_integrity(record["id"])
                    intel = _run_intelligence_pipeline(
                        current_user["id"],
                        purpose="emergency",
                        urgency="emergency",
                        integrity_verified=integrity["valid"],
                        record_id=record["id"],
                        emit_risk_alert=True,
                    )
                    decision = evaluate_access(
                        current_user,
                        record,
                        emg_perm_payload,
                        {"purpose": "emergency"},
                        required_role="doctor",
                    )

                    record_event(
                        current_user["id"],
                        "EMERGENCY_ACCESS_GRANTED",
                        f"Emergency ID: {emg_res} | Record ID: {record['id']} | Patient: {record['patient_id']}",
                    )
                    broadcast_alert(
                        "CRITICAL",
                        "EMERGENCY_ACCESS",
                        ("patient", "auditor", "admin"),
                        (
                            f"Doctor {current_user['full_name']} ({current_user['id']}) activated emergency break-glass access on "
                            f"{record['filename']} ({record['id']})."
                        ),
                        target_user_id=record["patient_id"],
                        record_id=record["id"],
                        actor_id=current_user["id"],
                    )

                    if not integrity["valid"]:
                        _trigger_tamper_alert(record, current_user["id"], reasons=integrity["reasons"])
                        st.error(
                            f"{_format_status_badge('tampered')} | Emergency viewing and download blocked: {integrity['summary']}"
                        )
                    elif decision["allowed"] and intel["zkp_ok"]:
                        data = retrieve_record(
                            record["id"],
                            user=current_user,
                            permission=emg_perm_payload,
                            context={"purpose": "emergency"},
                            required_role="doctor",
                        )
                        if data is not None:
                            record_event(
                                current_user["id"],
                                "EMERGENCY_RECORD_RETRIEVED",
                                f"Emergency ID: {emg_res} | Record ID: {record['id']} | Patient ID: {record['patient_id']}",
                            )
                            st.success("Emergency access granted (1-hour expiry). Alert broadcast.")
                            if record["filename"].lower().endswith((".txt", ".csv")):
                                st.text_area(
                                    "Emergency decrypted record preview",
                                    value=data.decode("utf-8", errors="replace"),
                                    height=180,
                                    disabled=True,
                                    key=f"emg_preview_{record['id']}",
                                )
                            st.download_button(
                                "Download Emergency Record",
                                data=data,
                                file_name=record["filename"],
                                mime="application/octet-stream",
                                key=f"emg_dl_{record['id']}",
                            )
                        else:
                            _trigger_tamper_alert(record, current_user["id"])
                            st.error("Emergency retrieval failed integrity verification.")
                    else:
                        st.error(f"Emergency authorization blocked: {decision['reason']}")
        else:
            st.info("No medical records are available.")

    with security_page:
        render_security_settings(current_user)


def render_auditor_dashboard(current_user):
    _require_role("auditor", auth_stage, current_user)

    st.header("🔍 Auditor Dashboard")
    st.caption("Read-only audit logs, ledger verification, tamper alerts, and integrity checks (no medical file contents).")
    _render_alerts_panel(current_user)

    @st.fragment(run_every="5s")
    def _auditor_live_summary():
        scan_summary = run_integrity_scan(actor_id=current_user["id"], update_timestamp=False)
        logs = get_audit_logs()
        failed_login_events = {
            "LOGIN_FAILED",
            "LOGIN_LOCKED",
            "PASSWORD_LOGIN_FAILED",
            "PASSWORD_LOCKED",
            "OTP_VERIFICATION_FAILED",
            "OTP_LOCKED",
            "WRONG_ROLE_LOGIN_ATTEMPT",
        }
        denied_events = {"ACCESS_DENIED", "UNAUTHORIZED_ACCESS_ATTEMPT"}
        failed_logins = sum(
            1
            for row in logs
            if str(row.get("event") or "").strip().upper() in failed_login_events
        )
        denied_attempts = sum(
            1
            for row in logs
            if str(row.get("event") or "").strip().upper() in denied_events
        )
        ledger_res = scan_summary["ledger_check"]

        a1, a2, a3 = st.columns(3)
        a1.metric("Total records", scan_summary["total_records"])
        a2.metric(_format_status_badge("verified"), scan_summary["verified_count"])
        a3.metric(_format_status_badge("tampered"), scan_summary["tampered_count"])

        b1, b2, b3 = st.columns(3)
        b1.metric("Ledger status", ledger_res.get("status", "UNKNOWN"))
        b2.metric("Failed logins", failed_logins)
        b3.metric("Denied access attempts", denied_attempts)

        last_rec_check = get_system_state("last_records_check_at") or "Not checked yet"
        last_led_check = get_system_state("last_ledger_check_at") or "Not checked yet"
        st.caption(
            f"Last records check: `{last_rec_check}` | Last ledger check: `{last_led_check}`"
        )

        tamper_alerts = get_tamper_alerts()
        if tamper_alerts:
            with st.expander(f"Tamper Alert List ({len(tamper_alerts)})", expanded=True):
                tamper_rows = [
                    {
                        "Record": f"{t.get('filename') or 'Unknown'} ({t.get('record_id') or '-'})",
                        "Patient": f"{t.get('patient_name') or 'Unknown'} ({t.get('patient_id') or '-'})",
                        "What Failed": t.get("message") or "-",
                        "Found At": t.get("created_at") or "-",
                        "Status": "Acknowledged" if t.get("acknowledged") else "🚨 Active",
                    }
                    for t in tamper_alerts
                ]
                st.dataframe(
                    pd.DataFrame(tamper_rows),
                    alt="Detected tamper alerts with affected patient and failure reason",
                )

    _auditor_live_summary()

    bc_status = get_blockchain_status()
    ledger_tab_label = (
        "Hyperledger Fabric Ledger"
        if bc_status.get("fabric_reachable")
        else "Audit Ledger (Hash Chain)"
    )

    audit_tab, ledger_tab, records_tab, emergency_tab, security_tab = st.tabs(
        ["Audit Logs", ledger_tab_label, "Record Integrity", "Emergency Audit", "Security Settings"]
    )

    with audit_tab:
        _render_audit_logs_tab("auditor")

    with ledger_tab:
        _render_ledger_tab("auditor")

    with records_tab:
        _render_record_integrity_tab("auditor", actor_id=current_user["id"])

    with emergency_tab:
        _render_emergency_audit_section(current_user, patient_only=False)

    with security_tab:
        render_security_settings(current_user)


def render_admin_dashboard(current_user):
    _require_role("admin", auth_stage, current_user)

    st.header("🖥️ Host Dashboard")
    st.caption(
        "Manage Host, Doctor, and Auditor accounts, view system status, logs, and backups "
        "(medical file contents are never exposed through Host controls)."
    )
    _render_alerts_panel(current_user)

    bc_status = get_blockchain_status()
    storage_status = get_storage_status()
    ledger_tab_label = (
        "Hyperledger Fabric Ledger"
        if bc_status.get("fabric_reachable")
        else "Audit Ledger (Hash Chain)"
    )

    overview_tab, backups_tab, audit_tab, ledger_tab, emergency_tab, security_tab = st.tabs(
        [
            "Accounts & System Status",
            "Backups",
            "Audit Logs",
            ledger_tab_label,
            "Emergency Audit",
            "Security Settings",
        ]
    )

    with overview_tab:
        if st.session_state.pop("host_clear_staff_form", False):
            for field_key in (
                "host_staff_name",
                "host_staff_username",
                "host_staff_password",
                "host_staff_confirm",
            ):
                st.session_state[field_key] = ""

        if st.session_state.pop("host_clear_reset_form", False):
            for field_key in ("host_reset_pwd", "host_reset_pwd_confirm"):
                st.session_state[field_key] = ""

        st.subheader("Create Host, Doctor, or Auditor Account")
        st.caption(
            "Only a logged-in Host can create Host, Doctor, and Auditor accounts here. "
            "New staff accounts must enroll in mandatory 2FA on first login."
        )
        staff_feedback = st.session_state.pop("host_create_staff_feedback", None)
        if staff_feedback:
            fb_level, fb_msg = staff_feedback
            if fb_level == "success":
                st.success(fb_msg)
            else:
                st.error(fb_msg)

        with st.form("host_create_staff_form"):
            staff_role = st.selectbox(
                "Account Role",
                ["doctor", "auditor", "admin"],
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
            clean_staff_name = staff_name.strip()
            clean_staff_username = staff_username.strip()
            if staff_role not in ("admin", "doctor", "auditor"):
                st.error("Host can only create Host, Doctor, or Auditor accounts here.")
            elif not clean_staff_name or not clean_staff_username:
                st.error("Full name and username are required.")
            elif len(staff_password) < 8:
                st.error("Password must contain at least 8 characters.")
            elif staff_password != staff_confirm:
                st.error("Passwords do not match.")
            else:
                ok_create, res_create = create_staff_account_as_host(
                    st.session_state.get("auth_token"),
                    clean_staff_name,
                    clean_staff_username,
                    staff_password,
                    staff_role,
                )
                if ok_create:
                    role_text = _role_label(staff_role)
                    record_event(
                        current_user["id"],
                        "STAFF_ACCOUNT_CREATED",
                        f"Role: {staff_role} | Username: {clean_staff_username} | Created account {res_create} by Host {current_user['id']}",
                    )
                    st.session_state.host_create_staff_feedback = (
                        "success",
                        f"Created {role_text} account — Username: `{clean_staff_username}` | "
                        f"Role: `{role_text}` | Account ID: `{res_create}`. "
                        "They must enroll in 2FA on first login.",
                    )
                    st.session_state.host_clear_staff_form = True
                    st.rerun()
                else:
                    st.error(res_create)

        st.divider()
        st.subheader("System Status")
        with st.expander("Remote access & host guide"):
            _render_host_guide()

        @st.fragment(run_every="5s")
        def _host_live_status():
            users_overview = get_all_users_security_overview()
            patients = get_all_patients()
            scan = run_integrity_scan(actor_id=current_user["id"], update_timestamp=False)
            verified_count = scan["verified_count"]
            tampered_count = scan["tampered_count"]
            ledger_status = scan["ledger_check"]

            con = db_module.connect()
            try:
                journal_mode = str(con.execute("PRAGMA journal_mode").fetchone()[0]).upper()
            finally:
                con.close()
            db_size_kb = (
                round(db_module.DB_PATH.stat().st_size / 1024, 1)
                if db_module.DB_PATH.exists()
                else 0.0
            )

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Total users", len(users_overview))
            m2.metric("Registered patients", len(patients))
            m3.metric("Stored records", scan["total_records"])
            m4.metric("Integrity verified", f"{verified_count}/{scan['total_records']}")

            s1, s2, s3 = st.columns(3)
            s1.metric("SQLite mode", journal_mode)
            s2.metric("Database size", f"{db_size_kb} KB")
            s3.metric("Ledger status", ledger_status.get("status", "UNKNOWN"))

            b1, b2, b3 = st.columns(3)
            b1.info(f"Storage backend: {storage_status['backend']}")
            b2.info(f"Ledger backend: {bc_status['backend']}")
            b3.info(f"External alerts: {get_external_alert_status()['backend']}")

            last_check = get_system_state("last_records_check_at") or "Not checked yet"
            st.caption(f"Last scheduled integrity check: `{last_check}`")

            if tampered_count > 0:
                st.error(f"{_format_status_badge('tampered')} — {tampered_count} record(s) failed verification.")

        _host_live_status()

        st.divider()
        st.subheader("All Registered Accounts & Security Status")
        manage_feedback = st.session_state.pop("host_manage_feedback", None)
        if manage_feedback:
            m_level, m_msg = manage_feedback
            if m_level == "success":
                st.success(m_msg)
            else:
                st.error(m_msg)

        users_overview = get_all_users_security_overview()
        if users_overview:
            rows = []
            locked_accounts = []
            staff_accounts = []
            for u in users_overview:
                pwd_locked, _ = is_lockout_active(u.get("password_locked_until"))
                otp_locked, _ = is_lockout_active(u.get("otp_locked_until"))
                is_locked = pwd_locked or otp_locked
                if is_locked:
                    locked_accounts.append(u)
                if u["role"] in ("admin", "doctor", "auditor"):
                    staff_accounts.append(u)
                rows.append(
                    {
                        "ID": u["id"],
                        "Name": u["full_name"],
                        "Username": u["username"],
                        "Role": _role_label(u["role"]).upper(),
                        "2FA Policy": "Mandatory" if is_2fa_mandatory(u["role"]) else "Optional",
                        "2FA Enrolled": "Yes" if u["totp_enrolled"] else "No",
                        "Status": "🔒 Locked" if is_locked else _format_status_badge("active"),
                    }
                )
            st.dataframe(
                pd.DataFrame(rows),
                alt="All registered accounts (ID, name, username, role, 2FA, and lock status)",
            )

            if staff_accounts:
                st.subheader("Reset Staff Password")
                with st.form("host_reset_password_form"):
                    reset_target = st.selectbox(
                        "Select staff account (Host, Doctor, or Auditor)",
                        staff_accounts,
                        format_func=lambda u: f"{u['username']} ({u['id']} - {_role_label(u['role'])})",
                        key="host_reset_user_select",
                    )
                    new_staff_pwd = st.text_input(
                        "New Password (minimum 8 characters)",
                        type="password",
                        key="host_reset_pwd",
                    )
                    confirm_staff_pwd = st.text_input(
                        "Confirm New Password",
                        type="password",
                        key="host_reset_pwd_confirm",
                    )
                    reset_submit_btn = st.form_submit_button(
                        "Reset Staff Password",
                        key="host_reset_pwd_btn",
                    )

                if reset_submit_btn:
                    _require_role("admin", auth_stage, current_user)
                    if len(new_staff_pwd) < 8:
                        st.error("New password must contain at least 8 characters.")
                    elif new_staff_pwd != confirm_staff_pwd:
                        st.error("Passwords do not match.")
                    else:
                        st.session_state.host_pending_reset_payload = {
                            "user_id": reset_target["id"],
                            "username": reset_target["username"],
                            "role": reset_target["role"],
                            "new_password": new_staff_pwd,
                            "confirm_password": confirm_staff_pwd,
                        }

                pending_reset = st.session_state.get("host_pending_reset_payload")
                if pending_reset:
                    st.warning(
                        f"Confirm resetting password for **{pending_reset['username']}** "
                        f"(`{pending_reset['user_id']}`, {_role_label(pending_reset['role'])})?"
                    )
                    rc1, rc2 = st.columns(2)
                    with rc1:
                        if st.button(
                            "Confirm Password Reset",
                            key="host_confirm_reset_pwd_btn",
                            type="primary",
                            width="stretch",
                        ):
                            _require_role("admin", auth_stage, current_user)
                            ok_rst, res_rst = reset_staff_password_as_host(
                                st.session_state.get("auth_token"),
                                pending_reset["user_id"],
                                pending_reset["new_password"],
                                pending_reset["confirm_password"],
                            )
                            st.session_state.host_pending_reset_payload = None
                            if ok_rst:
                                record_event(
                                    current_user["id"],
                                    "STAFF_PASSWORD_RESET",
                                    f"Reset password for {res_rst['id']} ({res_rst['username']}, role={res_rst['role']}) by Host {current_user['id']}",
                                )
                                st.session_state.host_manage_feedback = (
                                    "success",
                                    f"Password reset for `{res_rst['username']}` ({res_rst['id']}, {_role_label(res_rst['role'])}).",
                                )
                                st.session_state.host_clear_reset_form = True
                                st.rerun()
                            else:
                                st.session_state.host_manage_feedback = ("error", res_rst)
                                st.rerun()
                    with rc2:
                        if st.button(
                            "Cancel",
                            key="host_cancel_reset_pwd_btn",
                            width="stretch",
                        ):
                            st.session_state.host_pending_reset_payload = None
                            st.rerun()

            if locked_accounts:
                st.subheader("Clear Login Lock")
                target_user = st.selectbox(
                    "Locked account",
                    locked_accounts,
                    format_func=lambda u: f"{u['username']} ({u['id']} - {_role_label(u['role'])})",
                    key="host_unlock_user_select",
                )
                if st.session_state.get("host_pending_unlock_id") == target_user["id"]:
                    st.warning(
                        f"Confirm clearing login lock for **{target_user['username']}** "
                        f"(`{target_user['id']}`, {_role_label(target_user['role'])})?"
                    )
                    uc1, uc2 = st.columns(2)
                    with uc1:
                        if st.button(
                            "Confirm Clear Lock",
                            key="host_confirm_unlock_btn",
                            type="primary",
                            width="stretch",
                        ):
                            _require_role("admin", auth_stage, current_user)
                            ok_ul, res_ul = unlock_account_as_host(
                                st.session_state.get("auth_token"),
                                target_user["id"],
                            )
                            st.session_state.host_pending_unlock_id = None
                            if ok_ul:
                                record_event(
                                    current_user["id"],
                                    "ACCOUNT_UNLOCKED",
                                    f"Cleared login lock for {res_ul['id']} ({res_ul['username']}, role={res_ul['role']}) by Host {current_user['id']}",
                                )
                                st.session_state.host_manage_feedback = (
                                    "success",
                                    f"Cleared login lock for `{res_ul['username']}` ({res_ul['id']}).",
                                )
                                st.rerun()
                            else:
                                st.session_state.host_manage_feedback = ("error", res_ul)
                                st.rerun()
                    with uc2:
                        if st.button(
                            "Cancel",
                            key="host_cancel_unlock_btn",
                            width="stretch",
                        ):
                            st.session_state.host_pending_unlock_id = None
                            st.rerun()
                elif st.button("Clear Login Lock", key="host_unlock_btn"):
                    st.session_state.host_pending_unlock_id = target_user["id"]
                    st.rerun()

    with backups_tab:
        st.subheader("Host Backups")
        st.caption(
            "Backups snapshot database/ehr.db, database/encryption.key, and encrypted uploads with SHA-256 checksums. "
            "Restore is performed on the Host terminal using backup_restore.py restore while the server is stopped."
        )

        if st.button("Create Backup Now", key="host_create_backup_btn", type="primary"):
            _require_role("admin", auth_stage, current_user)
            try:
                backup_path = backup_restore.create_backup(db_module.ROOT / "backups")
                record_event(
                    current_user["id"],
                    "BACKUP_CREATED",
                    f"Backup created: {backup_path.name}",
                )
                st.success(f"Backup created: `{backup_path.name}`")
            except Exception as exc:
                st.error(f"Backup failed: {exc}")

        backups_root = db_module.ROOT / "backups"
        if backups_root.is_dir():
            backup_dirs = sorted(
                (p for p in backups_root.iterdir() if p.is_dir() and p.name.startswith("ehr_backup_")),
                reverse=True,
            )
        else:
            backup_dirs = []

        if backup_dirs:
            backup_rows = []
            for bdir in backup_dirs:
                ok_bak, msg_bak = backup_restore.verify_backup(bdir)
                backup_rows.append(
                    {
                        "Backup Folder": bdir.name,
                        "Verification": "VALID" if ok_bak else "INVALID",
                        "Details": msg_bak,
                    }
                )
            st.dataframe(
                pd.DataFrame(backup_rows),
                alt="Verified Host backup snapshots",
            )
        else:
            st.info("No backups created yet.")

    with audit_tab:
        _render_audit_logs_tab("admin")

    with ledger_tab:
        _render_ledger_tab("admin")

    with emergency_tab:
        _render_emergency_audit_section(current_user, patient_only=False)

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
