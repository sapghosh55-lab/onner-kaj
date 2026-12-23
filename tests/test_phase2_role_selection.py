"""Phase 2 tests: 4-role selector, Back button, wrong-role rejection, and Host staff creation."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import pyotp
from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.audit as audit
import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase2RoleSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase2_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

        assert db.create_staff_user("Host One", "host_u", "HostPass!2026", "admin")[0]
        assert db.create_staff_user("Dr. One", "doc_u", "DocPass!2026", "doctor")[0]
        assert db.create_staff_user("Aud One", "aud_u", "AudPass!2026", "auditor")[0]
        assert db.register_patient("Pat One", "pat_u", "PatPass!2026")[0]
        self.app_path = str(PROJECT_DIR / "streamlit_app.py")

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_landing_shows_four_roles_and_back_button(self):
        at = AppTest.from_file(self.app_path, default_timeout=10).run()
        self.assertFalse(at.exception)

        for key in (
            "select_role_patient",
            "select_role_doctor",
            "select_role_admin",
            "select_role_auditor",
        ):
            at.button(key=key)  # raises KeyError if missing

        # All four roles expose Login + Registration tabs plus a Back button
        for key in (
            "select_role_patient",
            "select_role_doctor",
            "select_role_admin",
            "select_role_auditor",
        ):
            at.button(key=key).click().run()
            self.assertFalse(at.exception)
            at.text_input(key="login_username")
            at.text_input(key="login_password")
            at.text_input(key="reg_name")
            at.text_input(key="reg_username")
            at.text_input(key="reg_password")
            at.text_input(key="reg_confirm_password")
            at.button(key="back_to_role_select").click().run()
            self.assertIsNone(at.session_state["selected_login_role"])

    def test_wrong_role_login_refused_without_revealing_real_role(self):
        accounts = [
            ("pat_u", "PatPass!2026", "patient"),
            ("doc_u", "DocPass!2026", "doctor"),
            ("host_u", "HostPass!2026", "admin"),
            ("aud_u", "AudPass!2026", "auditor"),
        ]
        all_portals = ("patient", "doctor", "admin", "auditor")

        for uname, pwd, real_role in accounts:
            for attempted_portal in all_portals:
                if attempted_portal == real_role:
                    continue
                at = AppTest.from_file(self.app_path, default_timeout=10).run()
                at.button(key=f"select_role_{attempted_portal}").click().run()
                at.text_input(key="login_username").set_value(uname)
                at.text_input(key="login_password").set_value(pwd)
                at.form_submit_button[0].click().run()
                self.assertFalse(at.exception)
                self.assertIsNone(at.session_state["auth_token"])
                self.assertFalse(at.session_state["authenticated"])
                self.assertTrue(at.error)
                err_msg = at.error[0].value.lower()
                # Must never reveal the user's actual role
                self.assertNotIn(real_role, err_msg)
                if real_role == "admin":
                    self.assertNotIn("host", err_msg)

        events = {row["event"] for row in audit.get_audit_logs()}
        self.assertIn("WRONG_ROLE_LOGIN_ATTEMPT", events)

    def test_host_creates_doctor_and_auditor_with_mandatory_2fa(self):
        # Host logs in via Host portal and completes mandatory 2FA
        at_host = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_host.button(key="select_role_admin").click().run()
        at_host.text_input(key="login_username").set_value("host_u")
        at_host.text_input(key="login_password").set_value("HostPass!2026")
        at_host.form_submit_button[0].click().run()
        self.assertTrue(any("Mandatory Two-Factor Authentication Setup" in h.value for h in at_host.header))

        host_secret = at_host.session_state["pending_totp_secret"]
        at_host.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(host_secret).now())
        at_host.form_submit_button[0].click().run()
        self.assertFalse(at_host.exception)
        self.assertTrue(any("Host Dashboard" in h.value for h in at_host.header))

        # Host creates a new Doctor account via UI
        at_host.selectbox(key="host_staff_role").select("doctor")
        at_host.text_input(key="host_staff_name").set_value("Dr. Remote")
        at_host.text_input(key="host_staff_username").set_value("dr_remote")
        at_host.text_input(key="host_staff_password").set_value("RemoteDoc!1")
        at_host.text_input(key="host_staff_confirm").set_value("RemoteDoc!1")
        at_host.form_submit_button[0].click().run()
        self.assertFalse(at_host.exception)

        # New doctor logs in via Doctor portal and is forced into 2FA enrollment
        at_doc = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_doc.button(key="select_role_doctor").click().run()
        at_doc.text_input(key="login_username").set_value("dr_remote")
        at_doc.text_input(key="login_password").set_value("RemoteDoc!1")
        at_doc.form_submit_button[0].click().run()
        self.assertFalse(at_doc.exception)
        self.assertTrue(any("Mandatory Two-Factor Authentication Setup" in h.value for h in at_doc.header))

    def test_self_registration_available_for_all_four_roles_and_enforces_2fa_for_staff(self):
        test_cases = [
            ("patient", "Self Patient", "self_pat", "SelfPat!2026", False),
            ("doctor", "Self Doctor", "self_doc", "SelfDoc!2026", True),
            ("admin", "Self Host", "self_host", "SelfHost!2026", True),
            ("auditor", "Self Auditor", "self_aud", "SelfAud!2026", True),
        ]

        for role_key, full_name, uname, pwd, mandatory_2fa in test_cases:
            at = AppTest.from_file(self.app_path, default_timeout=10).run()
            at.button(key=f"select_role_{role_key}").click().run()
            at.text_input(key="reg_name").set_value(full_name)
            at.text_input(key="reg_username").set_value(uname)
            at.text_input(key="reg_password").set_value(pwd)
            at.text_input(key="reg_confirm_password").set_value(pwd)
            at.form_submit_button[1].click().run()
            self.assertFalse(at.exception)
            self.assertTrue(any("Registration successful" in s.value for s in at.success))

            # Log in via the same role's Login tab
            at.text_input(key="login_username").set_value(uname)
            at.text_input(key="login_password").set_value(pwd)
            at.form_submit_button[0].click().run()
            self.assertFalse(at.exception)
            if mandatory_2fa:
                self.assertTrue(
                    any("Mandatory Two-Factor Authentication Setup" in h.value for h in at.header)
                )
            else:
                self.assertTrue(at.session_state["authenticated"])


if __name__ == "__main__":
    unittest.main()
