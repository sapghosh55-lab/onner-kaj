"""Phase 6 tests: Host/DB identity banner, failed-login & denied counters, audit/ledger auto-refresh, blocked staff registration, and 3-role end-to-end sync."""

import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path

import pyotp
from streamlit.testing.v1 import AppTest

os.environ["EHR_DISABLE_BG_MONITOR"] = "1"

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.audit as audit
import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase6SyncAndSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase6_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()
        self.app_path = str(PROJECT_DIR / "streamlit_app.py")

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _login_staff_with_2fa(self, role_key, username, password):
        at = AppTest.from_file(self.app_path, default_timeout=10).run()
        at.button(key=f"select_role_{role_key}").click().run()
        at.text_input(key="login_username").set_value(username)
        at.text_input(key="login_password").set_value(password)
        at.form_submit_button[0].click().run()
        secret = at.session_state["pending_totp_secret"]
        at.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(secret).now())
        at.form_submit_button[0].click().run()
        self.assertFalse(at.exception)
        self.assertTrue(at.session_state["authenticated"])
        return at

    def test_empty_db_warning_and_host_db_identity_shown_everywhere(self):
        at = AppTest.from_file(self.app_path, default_timeout=10).run()
        self.assertFalse(at.exception)

        identity = db.get_database_identity()
        self.assertEqual(identity["host_name"], socket.gethostname())
        self.assertEqual(len(identity["db_id"]), 8)
        self.assertFalse(identity["has_host"])

        self.assertTrue(
            any(
                "This computer has an empty database. If you are not the Host, close this app and open the Host's URL."
                in w.value
                for w in at.warning
            )
        )
        info_text = "\n".join(i.value for i in at.info)
        self.assertIn(identity["host_name"], info_text)
        self.assertIn(identity["db_id"], info_text)
        self.assertIn(f"Accounts: **{identity['account_count']}**", info_text)

        sidebar_text = "\n".join(c.value for c in at.sidebar.caption)
        self.assertIn(identity["host_name"], sidebar_text)
        self.assertIn(identity["db_id"], sidebar_text)
        self.assertIn(str(identity["account_count"]), sidebar_text)

        # Once Host account exists, empty-DB warning disappears
        assert db.create_staff_user("Host One", "host6", "HostPass!6", "admin")[0]
        at_with_host = AppTest.from_file(self.app_path, default_timeout=10).run()
        self.assertFalse(
            any("empty database" in w.value.lower() for w in at_with_host.warning)
        )

    def test_failed_login_and_denied_access_counters_match_app_events(self):
        assert db.create_staff_user("Host One", "host6", "HostPass!6", "admin")[0]
        assert db.create_staff_user("Auditor Six", "aud6", "AudPass!6", "auditor")[0]
        assert db.register_patient("Patient Six", "pat6", "PatPass!6")[0]

        # Trigger real UI failed logins until lockout (records LOGIN_FAILED and LOGIN_LOCKED)
        at_login = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_login.button(key="select_role_patient").click().run()
        for _ in range(db.MAX_PASSWORD_ATTEMPTS):
            at_login.text_input(key="login_username").set_value("pat6")
            at_login.text_input(key="login_password").set_value("WrongPass!99")
            at_login.form_submit_button[0].click().run()
            self.assertFalse(at_login.exception)

        # Also record lowercase access_denied and unauthorized_access_attempt
        audit.log_access_denied("D001", record_id="rec1", reason="Pending consent")
        audit.log_unauthorized_access_attempt("D001", target="P001", attempted_action="read", reason="Blocked")

        at_aud = self._login_staff_with_2fa("auditor", "aud6", "AudPass!6")
        metrics = {m.label: m.value for m in at_aud.metric}
        self.assertEqual(int(metrics["Failed logins"]), db.MAX_PASSWORD_ATTEMPTS)
        self.assertEqual(int(metrics["Denied access attempts"]), 2)

    def test_audit_and_ledger_refresh_5s_and_preserve_filters(self):
        app_text = (PROJECT_DIR / "streamlit_app.py").read_text(encoding="utf-8")
        # Both _render_audit_logs_tab and _render_ledger_tab must configure 5s fragment auto-refresh
        audit_section = app_text.split("def _render_audit_logs_tab", 1)[1].split("def _render_ledger_tab", 1)[0]
        ledger_section = app_text.split("def _render_ledger_tab", 1)[1].split("def _host_resource_availability", 1)[0]
        self.assertIn('@st.fragment(run_every="5s")', audit_section)
        self.assertIn('@st.fragment(run_every="5s")', ledger_section)

        assert db.create_staff_user("Host One", "host6", "HostPass!6", "admin")[0]
        assert db.create_staff_user("Auditor Six", "aud6", "AudPass!6", "auditor")[0]

        at_aud = self._login_staff_with_2fa("auditor", "aud6", "AudPass!6")
        initial_events = int(next(m.value for m in at_aud.metric if m.label == "Total Audit Events"))
        initial_ledger = int(next(m.value for m in at_aud.metric if m.label == "Total Ledger Entries"))

        # Set search & filter choices (Auditor role already exists from login)
        at_aud.text_input(key="auditor_log_search").set_value("USER_LOGIN")
        at_aud.selectbox(key="auditor_log_role_filter").select("Auditor").run()

        # New events arrive in DB from another user/session
        audit.log_event("P999", "SYNC_TEST_EVENT", "Background upload event 1")
        audit.log_event("D999", "SYNC_TEST_EVENT", "Background request event 2")

        # Simulate fragment refresh rerun without clearing search/filter state
        at_aud.run()
        self.assertFalse(at_aud.exception)
        updated_events = int(next(m.value for m in at_aud.metric if m.label == "Total Audit Events"))
        updated_ledger = int(next(m.value for m in at_aud.metric if m.label == "Total Ledger Entries"))
        self.assertEqual(updated_events, initial_events + 2)
        self.assertEqual(updated_ledger, initial_ledger + 2)
        self.assertEqual(at_aud.text_input(key="auditor_log_search").value, "USER_LOGIN")
        self.assertEqual(at_aud.selectbox(key="auditor_log_role_filter").value, "Auditor")

    def test_server_blocks_non_host_and_unauthenticated_staff_creation(self):
        assert db.create_staff_user("Host One", "host6", "HostPass!6", "admin")[0]
        assert db.register_patient("Pat Six", "pat6", "PatPass!6")[0]
        assert db.create_staff_user("Doc Six", "doc6", "DocPass!6", "doctor")[0]
        assert db.create_staff_user("Aud Six", "aud6", "AudPass!6", "auditor")[0]

        pat = db.authenticate("pat6", "PatPass!6")
        doc = db.authenticate("doc6", "DocPass!6")
        aud = db.authenticate("aud6", "AudPass!6")
        host = db.authenticate("host6", "HostPass!6")

        # 1. Public registration endpoint strictly rejects non-patient roles
        for role_key in ("doctor", "admin", "auditor", "ADMIN", ""):
            ok, _ = db.register_public_user("Attacker", f"atk_{role_key}", "StrongPass!9", role=role_key)
            self.assertFalse(ok)

        # 2. Unauthenticated or invalid token cannot create staff
        for bad_token in (None, "", "forged-token-123"):
            ok, _ = db.create_staff_account_as_host(bad_token, "New Doc", "newdoc1", "StrongPass!9", "doctor")
            self.assertFalse(ok)

        # 3. Authenticated patient, doctor, and auditor tokens cannot create staff
        pat_tok = db.create_auth_session(pat["id"], otp_verified=True)
        doc_tok = db.create_auth_session(doc["id"], otp_verified=True)
        aud_tok = db.create_auth_session(aud["id"], otp_verified=True)
        for tok in (pat_tok, doc_tok, aud_tok):
            ok, _ = db.create_staff_account_as_host(tok, "New Doc", "newdoc2", "StrongPass!9", "doctor")
            self.assertFalse(ok)

        # 4. Host session WITHOUT 2FA verification cannot create staff
        host_unverified_tok = db.create_auth_session(host["id"], otp_verified=False)
        ok_no_otp, _ = db.create_staff_account_as_host(
            host_unverified_tok, "New Doc", "newdoc3", "StrongPass!9", "doctor"
        )
        self.assertFalse(ok_no_otp)

        # 5. Authenticated, 2FA-verified Host CAN create Host (admin), doctor, and auditor accounts
        host_tok = db.create_auth_session(host["id"], otp_verified=True)
        ok_adm, adm_id = db.create_staff_account_as_host(host_tok, "Second Host", "host2", "StrongPass!9", "admin")
        self.assertTrue(ok_adm, adm_id)
        ok_doc, doc_id = db.create_staff_account_as_host(host_tok, "Real Doc", "realdoc", "StrongPass!9", "doctor")
        self.assertTrue(ok_doc, doc_id)
        ok_aud, aud_id = db.create_staff_account_as_host(host_tok, "Real Aud", "realaud", "StrongPass!9", "auditor")
        self.assertTrue(ok_aud, aud_id)

    def test_three_sessions_patient_doctor_auditor_end_to_end_sync(self):
        assert db.create_staff_user("Host One", "host6", "HostPass!6", "admin")[0]
        assert db.create_staff_user("Dr. Sync", "doc_sync", "DocPass!6", "doctor")[0]
        assert db.create_staff_user("Auditor Sync", "aud_sync", "AudPass!6", "auditor")[0]

        # Open 3 separate app sessions against the single Host database
        at_aud = self._login_staff_with_2fa("auditor", "aud_sync", "AudPass!6")
        at_doc = self._login_staff_with_2fa("doctor", "doc_sync", "DocPass!6")

        # Patient registers & logs in
        at_pat = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_pat.button(key="select_role_patient").click().run()
        at_pat.text_input(key="reg_name").set_value("Pat Sync")
        at_pat.text_input(key="reg_username").set_value("pat_sync")
        at_pat.text_input(key="reg_password").set_value("PatPass!6")
        at_pat.text_input(key="reg_confirm_password").set_value("PatPass!6")
        at_pat.form_submit_button[1].click().run()
        at_pat.text_input(key="login_username").set_value("pat_sync")
        at_pat.text_input(key="login_password").set_value("PatPass!6")
        at_pat.form_submit_button[0].click().run()
        self.assertTrue(at_pat.session_state["authenticated"])
        pat_id = at_pat.session_state["user_id"]

        # Step 1: Patient uploads a medical report
        report_bytes = b"PATIENT_SYNC_LAB_REPORT_OK"
        stored = storage.store_record(
            pat_id,
            "sync_report.txt",
            report_bytes,
            record_type="Blood Test",
            log_ledger=True,
        )

        # Step 2: Doctor refreshes session & sees the uploaded report, then requests access
        at_doc.run()
        self.assertFalse(at_doc.exception)
        doc_options = at_doc.selectbox(key="doctor_request_record_select").options
        self.assertTrue(any("sync_report.txt" in opt for opt in doc_options))
        target_rec = next(r for r in db.get_all_records() if r["id"] == stored["id"])
        at_doc.selectbox(key="doctor_request_record_select").select(target_rec)
        at_doc.button(key="doctor_request_btn").click().run()
        self.assertFalse(at_doc.exception)

        # Step 3: Patient refreshes session, sees pending request, and approves it
        at_pat.run()
        pending = db.get_pending_requests(pat_id)
        self.assertEqual(len(pending), 1)
        perm_id = pending[0]["id"]
        at_pat.button(key=f"approve_{perm_id}").click().run()
        self.assertFalse(at_pat.exception)

        # Step 4: Doctor refreshes session, sees approved record, and opens/decrypts it
        at_doc.run()
        at_doc.button(key="doctor_retrieve_btn").click().run()
        self.assertFalse(at_doc.exception)
        self.assertTrue(any("PATIENT_SYNC_LAB_REPORT_OK" in ta.value for ta in at_doc.text_area))

        # Step 5: Auditor refreshes without re-logging in and sees all workflow events
        at_aud.run()
        self.assertFalse(at_aud.exception)
        aud_df = at_aud.dataframe[0].value
        events_seen = set(aud_df["Event"].tolist())
        for expected_event in ("RECORD_UPLOADED", "ACCESS_REQUESTED", "CONSENT_APPROVED", "RECORD_RETRIEVED"):
            self.assertIn(expected_event, events_seen)


if __name__ == "__main__":
    unittest.main()
