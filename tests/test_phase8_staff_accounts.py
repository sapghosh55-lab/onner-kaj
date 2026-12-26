"""Phase 8 tests: Host Dashboard staff creation feedback/form-clear, case-insensitive & trimmed usernames, account directory, server-gated password reset & unlock with confirmation, non-enumerating errors, and separate-session logins."""

import os
import shutil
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

import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase8StaffAccountsTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase8_"))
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

        assert db.create_staff_user("Primary Host", "MainHost", "HostPass!2026", "admin")[0]
        assert db.register_patient("Pat Eight", "PatEight", "PatPass!2026")[0]

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _login_host_dashboard(self):
        at = AppTest.from_file(self.app_path, default_timeout=10).run()
        at.button(key="select_role_admin").click().run()
        at.text_input(key="login_username").set_value("  mainhost  ")
        at.text_input(key="login_password").set_value("HostPass!2026")
        at.form_submit_button[0].click().run()
        self.assertFalse(at.exception)
        secret = at.session_state["pending_totp_secret"]
        at.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(secret).now())
        at.form_submit_button[0].click().run()
        self.assertFalse(at.exception)
        self.assertTrue(at.session_state["authenticated"])
        return at

    def test_create_account_keeps_success_message_clears_form_and_lists_accounts_without_passwords(self):
        at_host = self._login_host_dashboard()

        # Create Doctor with surrounding spaces
        at_host.selectbox(key="host_staff_role").select("doctor")
        at_host.text_input(key="host_staff_name").set_value("Dr. Maya Lin")
        at_host.text_input(key="host_staff_username").set_value("  DrMaya  ")
        at_host.text_input(key="host_staff_password").set_value("DocSecret!99")
        at_host.text_input(key="host_staff_confirm").set_value("DocSecret!99")
        at_host.form_submit_button[0].click().run()
        self.assertFalse(at_host.exception)

        # Success message remains visible after st.rerun() with username, role, and account ID
        success_text = "\n".join(s.value for s in at_host.success)
        self.assertIn("DrMaya", success_text)
        self.assertIn("Doctor", success_text)
        self.assertIn("D001", success_text)

        # Form inputs are cleared
        self.assertEqual(at_host.text_input(key="host_staff_name").value, "")
        self.assertEqual(at_host.text_input(key="host_staff_username").value, "")
        self.assertEqual(at_host.text_input(key="host_staff_password").value, "")
        self.assertEqual(at_host.text_input(key="host_staff_confirm").value, "")

        # Create Auditor
        at_host.selectbox(key="host_staff_role").select("auditor")
        at_host.text_input(key="host_staff_name").set_value("Audit Sam")
        at_host.text_input(key="host_staff_username").set_value("  AudSam ")
        at_host.text_input(key="host_staff_password").set_value("AudSecret!99")
        at_host.text_input(key="host_staff_confirm").set_value("AudSecret!99")
        at_host.form_submit_button[0].click().run()
        self.assertFalse(at_host.exception)
        success_text_2 = "\n".join(s.value for s in at_host.success)
        self.assertIn("AudSam", success_text_2)
        self.assertIn("Auditor", success_text_2)
        self.assertIn("A001", success_text_2)

        # All Registered Accounts table shows ID, Name, Username, Role and NEVER passwords
        accounts_df = at_host.dataframe[0].value
        for col in ("ID", "Name", "Username", "Role"):
            self.assertIn(col, accounts_df.columns)
        self.assertEqual(
            set(accounts_df["Username"].tolist()),
            {"MainHost", "PatEight", "DrMaya", "AudSam"},
        )
        serialized_df = accounts_df.to_string()
        for secret_val in ("HostPass!2026", "DocSecret!99", "AudSecret!99", "PatPass!2026"):
            self.assertNotIn(secret_val, serialized_df)
        self.assertFalse(any("password" in c.lower() for c in accounts_df.columns))

        # Doctor and Auditor log in from separate sessions using case-insensitive + spaced usernames
        for role_key, login_input, pwd, expected_hdr in (
            ("doctor", "  drmaya ", "DocSecret!99", "Doctor Dashboard"),
            ("auditor", " AUDSAM  ", "AudSecret!99", "Auditor Dashboard"),
        ):
            at_staff = AppTest.from_file(self.app_path, default_timeout=10).run()
            at_staff.button(key=f"select_role_{role_key}").click().run()
            at_staff.text_input(key="login_username").set_value(login_input)
            at_staff.text_input(key="login_password").set_value(pwd)
            at_staff.form_submit_button[0].click().run()
            self.assertFalse(at_staff.exception)
            staff_secret = at_staff.session_state["pending_totp_secret"]
            at_staff.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(staff_secret).now())
            at_staff.form_submit_button[0].click().run()
            self.assertFalse(at_staff.exception)
            self.assertTrue(any(expected_hdr in h.value for h in at_staff.header))

    def test_usernames_case_insensitive_and_trimmed_on_creation_and_login(self):
        ok, doc_id = db.create_staff_user("Dr. Case", "  DrCaseUser  ", "CasePass!1", "doctor")
        self.assertTrue(ok)

        # Duplicate differing only by case or whitespace must be rejected
        for dup_name in ("drcaseuser", "DRCASEUSER", "  dRcAsEuSeR  "):
            ok_dup, _ = db.create_staff_user("Dup", dup_name, "CasePass!1", "doctor")
            self.assertFalse(ok_dup)

        # Patient registration also enforces case-insensitive uniqueness
        ok_p_dup, _ = db.register_patient("Dup Pat", "  pateight  ", "PatPass!2026")
        self.assertFalse(ok_p_dup)

        # Login works with different casing and surrounding spaces
        user_obj, status, _ = db.authenticate_with_status("  DRCASEUSER  ", "CasePass!1")
        self.assertEqual(status, "ok")
        self.assertEqual(user_obj["id"], doc_id)
        self.assertEqual(user_obj["username"], "DrCaseUser")

        # Case-conflict detector reports none on clean DB
        self.assertEqual(db.find_case_conflict_usernames(), {})

    def test_host_resets_staff_password_and_clears_lock_with_confirmation_audit_and_server_checks(self):
        ok_doc, doc_id = db.create_staff_user("Dr. Lock", "DocLock", "OldDocPass!1", "doctor")
        self.assertTrue(ok_doc)
        pat = db.authenticate("PatEight", "PatPass!2026")
        doc = db.authenticate("DocLock", "OldDocPass!1")
        host = db.authenticate("MainHost", "HostPass!2026")

        # Server-side permission enforcement for reset & unlock
        pat_tok = db.create_auth_session(pat["id"], otp_verified=True)
        doc_tok = db.create_auth_session(doc["id"], otp_verified=True)
        host_no_otp_tok = db.create_auth_session(host["id"], otp_verified=False)
        host_tok = db.create_auth_session(host["id"], otp_verified=True)

        for bad_tok in (None, "", "bad-token", pat_tok, doc_tok, host_no_otp_tok):
            ok_r, _ = db.reset_staff_password_as_host(bad_tok, doc_id, "NewDocPass!2", "NewDocPass!2")
            self.assertFalse(ok_r)
            ok_u, _ = db.unlock_account_as_host(bad_tok, doc_id)
            self.assertFalse(ok_u)

        # Patient password cannot be reset through staff reset helper
        ok_pat_rst, _ = db.reset_staff_password_as_host(host_tok, pat["id"], "NewPatPass!2", "NewPatPass!2")
        self.assertFalse(ok_pat_rst)

        # Lock Doctor account via 5 failed password attempts
        for _ in range(db.MAX_PASSWORD_ATTEMPTS):
            db.authenticate_with_status("doclock", "WrongPass!9")
        _, locked_status, _ = db.authenticate_with_status("doclock", "OldDocPass!1")
        self.assertEqual(locked_status, "locked")

        at_host = self._login_host_dashboard()

        # Clear login lock with confirmation
        at_host.selectbox(key="host_unlock_user_select").select(
            next(u for u in db.get_all_users_security_overview() if u["id"] == doc_id)
        )
        at_host.button(key="host_unlock_btn").click().run()
        self.assertTrue(any("Confirm clearing login lock" in w.value for w in at_host.warning))
        at_host.button(key="host_confirm_unlock_btn").click().run()
        self.assertFalse(at_host.exception)
        self.assertTrue(any("Cleared login lock" in s.value for s in at_host.success))
        _, post_unlock_status, _ = db.authenticate_with_status("doclock", "OldDocPass!1")
        self.assertEqual(post_unlock_status, "ok")

        # Reset Doctor password with confirmation
        at_host.selectbox(key="host_reset_user_select").select(
            next(u for u in db.get_all_users_security_overview() if u["id"] == doc_id)
        )
        at_host.text_input(key="host_reset_pwd").set_value("NewDocPass!2")
        at_host.text_input(key="host_reset_pwd_confirm").set_value("NewDocPass!2")
        at_host.form_submit_button[1].click().run()
        self.assertTrue(any("Confirm resetting password" in w.value for w in at_host.warning))
        at_host.button(key="host_confirm_reset_pwd_btn").click().run()
        self.assertFalse(at_host.exception)
        self.assertTrue(any("Password reset" in s.value for s in at_host.success))

        # Old password fails, new password works
        _, old_st, _ = db.authenticate_with_status("doclock", "OldDocPass!1")
        self.assertEqual(old_st, "invalid")
        _, new_st, _ = db.authenticate_with_status("doclock", "NewDocPass!2")
        self.assertEqual(new_st, "ok")

        # Audit log records unlock and password reset without exposing passwords
        logs = db.get_audit_logs()
        events = [row["event"] for row in logs]
        self.assertIn("ACCOUNT_UNLOCKED", events)
        self.assertIn("STAFF_PASSWORD_RESET", events)
        serialized_logs = "\n".join(f"{r['actor']} {r['event']} {r['details']}" for r in logs)
        self.assertNotIn("NewDocPass!2", serialized_logs)
        self.assertNotIn("OldDocPass!1", serialized_logs)

    def test_invalid_credentials_messages_do_not_reveal_existing_accounts(self):
        assert db.create_staff_user("Dr. Real", "RealDoc", "RealPass!1", "doctor")[0]

        cases = [
            ("doctor", "UnknownUser999", "SomePass!1"),
            ("doctor", "RealDoc", "WrongPass!1"),
            ("patient", "RealDoc", "RealPass!1"),
            ("auditor", "RealDoc", "RealPass!1"),
        ]
        errors_seen = []
        for portal, uname, pwd in cases:
            at = AppTest.from_file(self.app_path, default_timeout=10).run()
            at.button(key=f"select_role_{portal}").click().run()
            at.text_input(key="login_username").set_value(uname)
            at.text_input(key="login_password").set_value(pwd)
            at.form_submit_button[0].click().run()
            self.assertFalse(at.exception)
            self.assertTrue(at.error)
            errors_seen.append(at.error[0].value)

        self.assertEqual(set(errors_seen), {"Invalid credentials for the selected role."})


if __name__ == "__main__":
    unittest.main()
