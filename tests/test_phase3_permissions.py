"""Phase 3 tests: role permissions, cross-patient isolation, pending/revoked/expired, tamper, Host backups."""

import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import pyotp
from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.audit as audit
import modules.cadac as cadac
import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase3PermissionsTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase3_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

        assert db.register_patient("Patient One", "pat1", "PatPass!1")[0]
        assert db.register_patient("Patient Two", "pat2", "PatPass!2")[0]
        assert db.create_staff_user("Doctor One", "doc1", "DocPass!1", "doctor")[0]
        assert db.create_staff_user("Auditor One", "aud1", "AudPass!1", "auditor")[0]
        assert db.create_staff_user("Host One", "host1", "HostPass!1", "admin")[0]

        self.pat1 = db.authenticate("pat1", "PatPass!1")
        self.pat2 = db.authenticate("pat2", "PatPass!2")
        self.doc1 = db.authenticate("doc1", "DocPass!1")
        self.aud1 = db.authenticate("aud1", "AudPass!1")
        self.host1 = db.authenticate("host1", "HostPass!1")

        self.rec_meta = storage.store_record("P001", "summary.txt", b"Patient 1 confidential note")
        self.record = db.get_record(self.rec_meta["id"])
        self.app_path = str(PROJECT_DIR / "streamlit_app.py")

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_cross_patient_record_and_consent_isolation(self):
        # Patient 2 cannot read Patient 1's record
        decision = cadac.evaluate_access(self.pat2, self.record, required_role="patient")
        self.assertFalse(decision["allowed"])
        self.assertIsNone(
            storage.retrieve_record(self.record["id"], user=self.pat2, required_role="patient")
        )

        # Patient 1 can read own record
        self.assertEqual(
            storage.retrieve_record(self.record["id"], user=self.pat1, required_role="patient"),
            b"Patient 1 confidential note",
        )

        # Patient 2 cannot approve/deny/revoke Patient 1's permission request
        ok_req, _ = db.request_access(self.record["id"], "P001", "D001")
        self.assertTrue(ok_req)
        perm = db.get_pending_requests("P001")[0]

        authz = cadac.authorize_permission_action(self.pat2, self.record, "approve", permission=perm)
        self.assertFalse(authz["allowed"])
        self.assertFalse(db.update_permission(perm["id"], "approved", patient_id="P002", duration_hours=24))
        self.assertEqual(db.get_permissions(patient_id="P001")[0]["status"], "pending")

    def test_pending_revoked_and_expired_permissions(self):
        ok_req, _ = db.request_access(self.record["id"], "P001", "D001")
        self.assertTrue(ok_req)
        perm = db.get_permissions(doctor_id="D001")[0]

        # Pending: blocked
        self.assertFalse(db.has_access(self.record["id"], "D001"))
        self.assertEqual(db.get_doctor_active_permissions("D001"), [])
        self.assertFalse(
            cadac.evaluate_access(self.doc1, self.record, perm, required_role="doctor")["allowed"]
        )
        self.assertIsNone(
            storage.retrieve_record(self.record["id"], user=self.doc1, permission=perm, required_role="doctor")
        )

        # Approved for 24 hours: allowed
        self.assertTrue(db.update_permission(perm["id"], "approved", patient_id="P001", duration_hours=24))
        perm_approved = db.get_permissions(doctor_id="D001")[0]
        self.assertIsNotNone(perm_approved["expires_at"])
        self.assertTrue(db.has_access(self.record["id"], "D001"))
        self.assertEqual(len(db.get_doctor_active_permissions("D001")), 1)
        self.assertEqual(
            storage.retrieve_record(self.record["id"], user=self.doc1, permission=perm_approved, required_role="doctor"),
            b"Patient 1 confidential note",
        )

        # Expired: blocked on DB + CADAC + storage, and allows doctor to re-request
        past_expiry = (datetime.now() - timedelta(minutes=5)).isoformat()
        con = db.connect()
        try:
            con.execute("UPDATE permissions SET expires_at=? WHERE id=?", (past_expiry, perm["id"]))
            con.commit()
        finally:
            con.close()

        perm_expired = db.get_permissions(doctor_id="D001")[0]
        self.assertTrue(perm_expired["is_expired"])
        self.assertEqual(perm_expired["effective_status"], "expired")
        self.assertFalse(db.has_access(self.record["id"], "D001"))
        self.assertEqual(db.get_active_permissions("P001"), [])
        self.assertEqual(db.get_doctor_active_permissions("D001"), [])

        dec_exp = cadac.evaluate_access(self.doc1, self.record, perm_expired, required_role="doctor")
        self.assertFalse(dec_exp["allowed"])
        self.assertIn("expired", dec_exp["reason"].lower())
        self.assertIsNone(
            storage.retrieve_record(self.record["id"], user=self.doc1, permission=perm_expired, required_role="doctor")
        )

        # Doctor can re-request after expiration -> patient approves -> revokes -> blocked
        ok_re, msg_re = db.request_access(self.record["id"], "P001", "D001")
        self.assertTrue(ok_re, msg_re)
        self.assertTrue(db.update_permission(perm["id"], "approved", patient_id="P001", duration_hours=6))
        self.assertTrue(db.update_permission(perm["id"], "revoked", patient_id="P001"))
        perm_revoked = db.get_permissions(doctor_id="D001")[0]
        self.assertFalse(db.has_access(self.record["id"], "D001"))
        self.assertFalse(
            cadac.evaluate_access(self.doc1, self.record, perm_revoked, required_role="doctor")["allowed"]
        )
        self.assertIsNone(
            storage.retrieve_record(self.record["id"], user=self.doc1, permission=perm_revoked, required_role="doctor")
        )

    def test_tampered_file_blocks_decryption_and_flags_integrity(self):
        ok_req, _ = db.request_access(self.record["id"], "P001", "D001")
        self.assertTrue(ok_req)
        perm = db.get_permissions(doctor_id="D001")[0]
        self.assertTrue(db.update_permission(perm["id"], "approved", patient_id="P001", duration_hours=24))
        perm_approved = db.get_permissions(doctor_id="D001")[0]

        # Tamper the encrypted file on disk
        enc_path = Path(self.record["filepath"])
        enc_path.write_bytes(enc_path.read_bytes() + b"TAMPER")

        self.assertFalse(storage.verify_record(self.record["id"]))
        self.assertIsNone(
            storage.retrieve_record(self.record["id"], user=self.pat1, required_role="patient")
        )
        self.assertIsNone(
            storage.retrieve_record(self.record["id"], user=self.doc1, permission=perm_approved, required_role="doctor")
        )

    def test_auditor_and_host_cannot_access_medical_file_contents(self):
        for staff_user, role_name in ((self.aud1, "auditor"), (self.host1, "admin")):
            dec = cadac.evaluate_access(staff_user, self.record, required_role=role_name)
            self.assertFalse(dec["allowed"])
            self.assertIsNone(
                storage.retrieve_record(self.record["id"], user=staff_user, required_role=role_name)
            )

    def test_ui_patient_download_duration_history_and_host_backup(self):
        # Doctor requests access first
        db.request_access(self.record["id"], "P001", "D001")

        # Patient logs in, views own record, approves with 24h duration, checks access history
        at_p = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_p.button(key="select_role_patient").click().run()
        at_p.text_input(key="login_username").set_value("pat1")
        at_p.text_input(key="login_password").set_value("PatPass!1")
        at_p.form_submit_button[0].click().run()
        self.assertFalse(at_p.exception)

        at_p.button(key="patient_open_record_btn").click().run()
        self.assertFalse(at_p.exception)
        self.assertTrue(any("Patient 1 confidential note" in ta.value for ta in at_p.text_area))

        perm = db.get_pending_requests("P001")[0]
        at_p.selectbox(key=f"duration_{perm['id']}").select(24)
        at_p.button(key=f"approve_{perm['id']}").click().run()
        self.assertFalse(at_p.exception)
        approved = db.get_active_permissions("P001")[0]
        self.assertIsNotNone(approved["expires_at"])

        history = db.get_patient_access_history("P001")
        self.assertTrue(any(h["event"] == "RECORD_RETRIEVED" for h in history))
        self.assertTrue(any(h["event"] == "CONSENT_APPROVED" for h in history))

        # Host logs in with mandatory 2FA, views system status and creates backup (no medical contents)
        at_h = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_h.button(key="select_role_admin").click().run()
        at_h.text_input(key="login_username").set_value("host1")
        at_h.text_input(key="login_password").set_value("HostPass!1")
        at_h.form_submit_button[0].click().run()
        h_secret = at_h.session_state["pending_totp_secret"]
        at_h.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(h_secret).now())
        at_h.form_submit_button[0].click().run()
        self.assertFalse(at_h.exception)

        at_h.button(key="host_create_backup_btn").click().run()
        self.assertFalse(at_h.exception)
        self.assertTrue(any("Backup created:" in s.value for s in at_h.success))
        # Ensure Host UI never exposes medical file contents
        all_text = "\n".join(
            [*(ta.value for ta in at_h.text_area), *(m.value for m in at_h.markdown)]
        )
        self.assertNotIn("Patient 1 confidential note", all_text)

    def test_ui_patient_upload_doctor_request_accept_and_revoke(self):
        # 1. Patient registers via UI and has a medical report stored
        at_reg = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_reg.button(key="select_role_patient").click().run()
        at_reg.text_input(key="reg_name").set_value("New Patient")
        at_reg.text_input(key="reg_username").set_value("pat_new")
        at_reg.text_input(key="reg_password").set_value("NewPat!123")
        at_reg.text_input(key="reg_confirm_password").set_value("NewPat!123")
        at_reg.form_submit_button[1].click().run()
        self.assertFalse(at_reg.exception)
        new_pat = db.authenticate("pat_new", "NewPat!123")
        self.assertIsNotNone(new_pat)

        rec_meta = storage.store_record(
            new_pat["id"],
            "checkup_report.txt",
            b"Glucose: 98 mg/dL - normal",
            record_type="Blood Test",
        )

        # 2. Doctor logs in (with mandatory 2FA), sees the newly uploaded report, and sends checkup request
        at_d = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_d.button(key="select_role_doctor").click().run()
        at_d.text_input(key="login_username").set_value("doc1")
        at_d.text_input(key="login_password").set_value("DocPass!1")
        at_d.form_submit_button[0].click().run()
        d_secret = at_d.session_state["pending_totp_secret"]
        at_d.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(d_secret).now())
        at_d.form_submit_button[0].click().run()
        self.assertFalse(at_d.exception)

        doctor_records = db.get_all_records()
        target_rec = next(r for r in doctor_records if r["id"] == rec_meta["id"])
        at_d.selectbox(key="doctor_request_record_select").select(target_rec)
        at_d.text_input(key="doctor_request_reason").set_value("Annual checkup review")
        at_d.button(key="doctor_request_btn").click().run()
        self.assertFalse(at_d.exception)
        self.assertTrue(any("Request submitted" in s.value for s in at_d.success))
        self.assertEqual(len(db.get_pending_requests(new_pat["id"])), 1)

        # 3. Patient logs in, sees pending banner, accepts the doctor's request
        at_p = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_p.button(key="select_role_patient").click().run()
        at_p.text_input(key="login_username").set_value("pat_new")
        at_p.text_input(key="login_password").set_value("NewPat!123")
        at_p.form_submit_button[0].click().run()
        self.assertFalse(at_p.exception)
        self.assertTrue(any("pending doctor access request" in i.value.lower() for i in at_p.info))

        perm = db.get_pending_requests(new_pat["id"])[0]
        at_p.selectbox(key=f"duration_{perm['id']}").select(24)
        at_p.button(key=f"approve_{perm['id']}").click().run()
        self.assertFalse(at_p.exception)
        self.assertEqual(len(db.get_active_permissions(new_pat["id"])), 1)

        # 4. Doctor refreshes, authorizes, and reads the decrypted checkup report
        at_d.button(key="doctor_refresh_approved_btn").click().run()
        self.assertFalse(at_d.exception)
        at_d.button(key="doctor_retrieve_btn").click().run()
        self.assertFalse(at_d.exception)
        self.assertTrue(any("Glucose: 98 mg/dL - normal" in ta.value for ta in at_d.text_area))

        # 5. Patient initiates revoke (confirmation prompt required) and confirms revocation
        at_p.button(key=f"revoke_{perm['id']}").click().run()
        self.assertFalse(at_p.exception)
        self.assertEqual(len(db.get_active_permissions(new_pat["id"])), 1)
        at_p.button(key=f"confirm_revoke_{perm['id']}").click().run()
        self.assertFalse(at_p.exception)
        self.assertEqual(db.get_active_permissions(new_pat["id"]), [])
        self.assertEqual(db.get_doctor_active_permissions("D001"), [])

        at_d.button(key="doctor_refresh_approved_btn").click().run()
        self.assertFalse(at_d.exception)
        self.assertFalse(any(b.key == "doctor_retrieve_btn" for b in at_d.button))


if __name__ == "__main__":
    unittest.main()
