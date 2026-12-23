"""Phase 0 security tests: no default credentials, host setup, password lockout, and gitignore checks."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase0SecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase0_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        db.DB_PATH = self.tmp_dir / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

    def tearDown(self):
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_no_hardcoded_demo_users_or_passwords(self):
        self.assertFalse(db.has_user_with_role("admin"))
        self.assertFalse(db.has_user_with_role("doctor"))
        self.assertFalse(db.has_user_with_role("auditor"))
        self.assertIsNone(db.authenticate("doctor", "doctor123"))
        self.assertIsNone(db.authenticate("auditor", "auditor123"))
        self.assertIsNone(db.authenticate("admin", "admin123"))

        app_text = (PROJECT_DIR / "streamlit_app.py").read_text(encoding="utf-8")
        db_text = (PROJECT_DIR / "modules" / "database.py").read_text(encoding="utf-8")
        for leaked in ("doctor123", "auditor123", "admin123"):
            self.assertNotIn(leaked, app_text)
            self.assertNotIn(leaked, db_text)

    def test_gitignore_covers_root_runtime_files(self):
        gitignore = (PROJECT_DIR / ".gitignore").read_text(encoding="utf-8")
        for pattern in ("database/encryption.key", "database/*.db", "uploads/", "venv/"):
            self.assertIn(pattern, gitignore)

    def test_create_staff_user_validation_and_roles(self):
        ok, msg = db.create_staff_user("Short", "host1", "short", "admin")
        self.assertFalse(ok)

        ok, msg = db.create_staff_user("Bad Role", "user1", "StrongPass!9", "patient")
        self.assertFalse(ok)

        ok, adm_id = db.create_staff_user("Host User", "host_admin", "HostPass!2026", "admin")
        self.assertTrue(ok)
        self.assertEqual(adm_id, "ADM001")

        ok, doc_id = db.create_staff_user("Dr. Maya", "dr_maya", "DocPass!2026", "doctor")
        self.assertTrue(ok)
        self.assertEqual(doc_id, "D001")

        ok, aud_id = db.create_staff_user("Audit Sam", "aud_sam", "AudPass!2026", "auditor")
        self.assertTrue(ok)
        self.assertEqual(aud_id, "A001")

        ok_dup, _ = db.create_staff_user("Dup", "dr_maya", "DocPass!2026", "doctor")
        self.assertFalse(ok_dup)

    def test_failed_password_lockout_and_reset(self):
        ok, _ = db.create_staff_user("Dr. Lock", "dr_lock", "CorrectPass!1", "doctor")
        self.assertTrue(ok)

        for attempt in range(1, db.MAX_PASSWORD_ATTEMPTS):
            user, status, meta = db.authenticate_with_status("dr_lock", "WrongPass!1")
            self.assertIsNone(user)
            self.assertEqual(status, "invalid")
            self.assertEqual(meta["attempts"], attempt)

        # 5th failed attempt locks the account
        user, status, meta = db.authenticate_with_status("dr_lock", "WrongPass!1")
        self.assertIsNone(user)
        self.assertEqual(status, "locked")
        self.assertGreater(meta["remaining_seconds"], 0)

        # Even the correct password must be rejected while locked
        user, status, _ = db.authenticate_with_status("dr_lock", "CorrectPass!1")
        self.assertIsNone(user)
        self.assertEqual(status, "locked")

        # Separate account resets counter on successful login
        ok, _ = db.register_patient("Pat One", "pat_one", "PatientPass!1")
        self.assertTrue(ok)
        _, status, _ = db.authenticate_with_status("pat_one", "WrongPass!1")
        self.assertEqual(status, "invalid")
        user, status, _ = db.authenticate_with_status("pat_one", "PatientPass!1")
        self.assertEqual(status, "ok")
        self.assertEqual(user["password_failed_attempts"], 0)

    def test_ui_login_lockout_and_no_demo_banner(self):
        app_path = str(PROJECT_DIR / "streamlit_app.py")
        at = AppTest.from_file(app_path, default_timeout=10).run()
        self.assertFalse(at.exception)
        self.assertTrue(any("setup_host.py" in i.value for i in at.info))
        self.assertFalse(any("doctor123" in i.value for i in at.info))

        ok, _ = db.create_staff_user("Host One", "host1", "HostPass!2026", "admin")
        self.assertTrue(ok)

        at.button(key="select_role_admin").click().run()
        for _ in range(db.MAX_PASSWORD_ATTEMPTS):
            at.text_input(key="login_username").set_value("host1")
            at.text_input(key="login_password").set_value("WrongPass!999")
            at.form_submit_button[0].click().run()
            self.assertFalse(at.exception)

        self.assertTrue(any("Too many failed password attempts" in e.value for e in at.error))
        logs = db.get_audit_logs()
        events = {row["event"] for row in logs}
        self.assertIn("LOGIN_FAILED", events)
        self.assertIn("LOGIN_LOCKED", events)
        serialized = "\n".join(f"{r['actor']} {r['event']} {r['details']}" for r in logs)
        self.assertNotIn("WrongPass!999", serialized)


if __name__ == "__main__":
    unittest.main()
