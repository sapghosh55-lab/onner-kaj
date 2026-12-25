"""Phase 7 tests: Host-computer-verified Host creation, Host Dashboard creating Host/Doctor/Auditor, remote refusal, public Patient registration, and mandatory 2FA."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pyotp
from streamlit.testing.v1 import AppTest

os.environ["EHR_DISABLE_BG_MONITOR"] = "1"

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.database as db
import modules.security as sec
import modules.storage as storage


def _fake_client_context(remote_ip, headers=None):
    return SimpleNamespace(
        remote_ip=remote_ip,
        headers=headers or {},
    )


class Phase7HostPortalAccessTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase7_"))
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

    def test_first_host_account_created_from_host_127_with_2fa_and_audit(self):
        with patch(
            "streamlit.runtime.context._get_client_context",
            return_value=_fake_client_context("127.0.0.1"),
        ):
            at = AppTest.from_file(self.app_path, default_timeout=10).run()
            at.button(key="select_role_admin").click().run()
            self.assertFalse(at.exception)

            # Tab title is "Create First Host Account" when no Host exists
            tab_labels = [t.label for t in at.tabs]
            self.assertIn("Create First Host Account", tab_labels)

            at.text_input(key="host_reg_name").set_value("First Host")
            at.text_input(key="host_reg_username").set_value("first_host")
            at.text_input(key="host_reg_password").set_value("HostPass!2026")
            at.text_input(key="host_reg_confirm_password").set_value("HostPass!2026")
            at.form_submit_button[1].click().run()
            self.assertFalse(at.exception)
            self.assertTrue(any("Host account created!" in s.value for s in at.success))

            # Mandatory 2FA enforced on first login
            at.text_input(key="login_username").set_value("first_host")
            at.text_input(key="login_password").set_value("HostPass!2026")
            at.form_submit_button[0].click().run()
            self.assertFalse(at.exception)
            self.assertTrue(
                any("Mandatory Two-Factor Authentication Setup" in h.value for h in at.header)
            )

            events = [row["event"] for row in db.get_audit_logs()]
            self.assertIn("HOST_ACCOUNT_CREATED", events)

    def test_forgot_host_password_works_on_host_tailscale_ip_and_loopback(self):
        assert db.create_staff_user("Existing Host", "old_host", "HostPass!2026", "admin")[0]

        # Simulate Host computer opening its own Tailscale address (100.88.77.66)
        # by marking 100.88.77.66 as bound on a local interface of this Host.
        host_ts_ip = "100.88.77.66"
        with (
            patch(
                "streamlit.runtime.context._get_client_context",
                return_value=_fake_client_context(host_ts_ip),
            ),
            patch(
                "modules.security.is_local_host_ip",
                side_effect=lambda ip: ip == host_ts_ip,
            ),
        ):
            at = AppTest.from_file(self.app_path, default_timeout=10).run()
            at.button(key="select_role_admin").click().run()
            self.assertFalse(at.exception)
            self.assertIn("Create a new Host account", [t.label for t in at.tabs])

            at.text_input(key="host_reg_name").set_value("Recovery Host")
            at.text_input(key="host_reg_username").set_value("recovery_host")
            at.text_input(key="host_reg_password").set_value("RecoverPass!2026")
            at.text_input(key="host_reg_confirm_password").set_value("RecoverPass!2026")
            at.form_submit_button[1].click().run()
            self.assertFalse(at.exception)
            self.assertTrue(any("Host account created!" in s.value for s in at.success))

        # New Host account must still complete mandatory 2FA on first login
        at.text_input(key="login_username").set_value("recovery_host")
        at.text_input(key="login_password").set_value("RecoverPass!2026")
        at.form_submit_button[0].click().run()
        self.assertTrue(
            any("Mandatory Two-Factor Authentication Setup" in h.value for h in at.header)
        )

    def test_remote_computer_and_uncertain_requests_are_refused(self):
        # 1. Remote computer on Tailscale (100.64.99.200) even when no Host exists -> refused
        remote_ip = "100.64.99.200"
        with patch(
            "streamlit.runtime.context._get_client_context",
            return_value=_fake_client_context(remote_ip),
        ):
            at_remote = AppTest.from_file(self.app_path, default_timeout=10).run()
            at_remote.button(key="select_role_admin").click().run()
            self.assertFalse(at_remote.exception)
            self.assertFalse(any(t.key == "host_reg_name" for t in at_remote.text_input))
            self.assertTrue(any("Public registration is disabled" in i.value for i in at_remote.info))

            ok, msg, meta = db.create_host_on_host_machine(
                "Remote Attacker", "remote_host", "StrongPass!9", "StrongPass!9"
            )
            self.assertFalse(ok)
            self.assertEqual(meta["status"], "refused_remote")
            self.assertIn("Host computer", msg)

        # 2. Proxy forwarding headers on 127.0.0.1 -> cannot be sure -> refused
        with patch(
            "streamlit.runtime.context._get_client_context",
            return_value=_fake_client_context("127.0.0.1", headers={"X-Forwarded-For": remote_ip}),
        ):
            is_host, _, _ = sec.is_browser_on_host_computer()
            self.assertFalse(is_host)
            ok_proxy, _, meta_proxy = db.create_host_on_host_machine(
                "Proxied Attacker", "proxied_host", "StrongPass!9", "StrongPass!9"
            )
            self.assertFalse(ok_proxy)
            self.assertEqual(meta_proxy["status"], "refused_remote")

        # 3. Missing client context / unknown IP / 0.0.0.0 -> cannot be sure -> refused
        for bad_ctx in (None, _fake_client_context(None), _fake_client_context("0.0.0.0")):
            with patch(
                "streamlit.runtime.context._get_client_context",
                return_value=bad_ctx,
            ):
                is_host, _, _ = sec.is_browser_on_host_computer()
                self.assertFalse(is_host)
                ok_bad, _, _ = db.create_host_on_host_machine(
                    "Unknown Client", "unk_host", "StrongPass!9", "StrongPass!9"
                )
                self.assertFalse(ok_bad)

        # 4. Remote computer cannot register as Doctor or Auditor either,
        # while Patient registration stays public from another computer.
        with patch(
            "streamlit.runtime.context._get_client_context",
            return_value=_fake_client_context(remote_ip),
        ):
            for role_key in ("doctor", "auditor"):
                at_staff = AppTest.from_file(self.app_path, default_timeout=10).run()
                at_staff.button(key=f"select_role_{role_key}").click().run()
                self.assertFalse(any(t.key == "reg_name" for t in at_staff.text_input))
                ok_s, _ = db.register_public_user("Remote Staff", f"rem_{role_key}", "StrongPass!9", role=role_key)
                self.assertFalse(ok_s)

            at_pat = AppTest.from_file(self.app_path, default_timeout=10).run()
            at_pat.button(key="select_role_patient").click().run()
            at_pat.text_input(key="reg_name").set_value("Remote Patient")
            at_pat.text_input(key="reg_username").set_value("rem_pat")
            at_pat.text_input(key="reg_password").set_value("PatPass!2026")
            at_pat.text_input(key="reg_confirm_password").set_value("PatPass!2026")
            at_pat.form_submit_button[1].click().run()
            self.assertFalse(at_pat.exception)
            self.assertTrue(any("Registration successful" in s.value for s in at_pat.success))

    def test_logged_in_host_creates_host_doctor_and_auditor_from_dashboard_with_audit_and_2fa(self):
        assert db.create_staff_user("Primary Host", "main_host", "HostPass!2026", "admin")[0]

        at_host = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_host.button(key="select_role_admin").click().run()
        at_host.text_input(key="login_username").set_value("main_host")
        at_host.text_input(key="login_password").set_value("HostPass!2026")
        at_host.form_submit_button[0].click().run()
        secret = at_host.session_state["pending_totp_secret"]
        at_host.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(secret).now())
        at_host.form_submit_button[0].click().run()
        self.assertTrue(at_host.session_state["authenticated"])

        created_staff = [
            ("admin", "Second Host", "second_host"),
            ("doctor", "Dr. Website", "doc_web"),
            ("auditor", "Aud Website", "aud_web"),
        ]
        for role_key, full_name, uname in created_staff:
            at_host.selectbox(key="host_staff_role").select(role_key)
            at_host.text_input(key="host_staff_name").set_value(full_name)
            at_host.text_input(key="host_staff_username").set_value(uname)
            at_host.text_input(key="host_staff_password").set_value("StaffPass!2026")
            at_host.text_input(key="host_staff_confirm").set_value("StaffPass!2026")
            at_host.form_submit_button[0].click().run()
            self.assertFalse(at_host.exception)

        logs = [row for row in db.get_audit_logs() if row["event"] == "STAFF_ACCOUNT_CREATED"]
        self.assertEqual(len(logs), 3)

        # Each created staff account enforces mandatory 2FA on first login
        for role_key, _, uname in created_staff:
            at_staff = AppTest.from_file(self.app_path, default_timeout=10).run()
            at_staff.button(key=f"select_role_{role_key}").click().run()
            at_staff.text_input(key="login_username").set_value(uname)
            at_staff.text_input(key="login_password").set_value("StaffPass!2026")
            at_staff.form_submit_button[0].click().run()
            self.assertTrue(
                any("Mandatory Two-Factor Authentication Setup" in h.value for h in at_staff.header)
            )


if __name__ == "__main__":
    unittest.main()
