"""Phase 4 tests: Auditor interface, unified UI status/confirm, ledger cross-checks, and deduplicated tamper detection."""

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

import modules.audit as audit
import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase4InterfaceAndTamperTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase4_ui_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

        assert db.register_patient("Alice Patient", "alice_p4", "AlicePass!4")[0]
        assert db.create_staff_user("Dr. Bob", "bob_doc4", "DocPass!4", "doctor")[0]
        assert db.create_staff_user("Dr. Carol", "carol_doc4", "DocPass!4", "doctor")[0]
        assert db.create_staff_user("Auditor Eve", "eve_aud4", "AudPass!4", "auditor")[0]
        assert db.create_staff_user("Host Admin", "host_adm4", "HostPass!4", "admin")[0]

        self.patient = db.authenticate("alice_p4", "AlicePass!4")
        self.doc_with_access = db.authenticate("bob_doc4", "DocPass!4")
        self.doc_no_access = db.authenticate("carol_doc4", "DocPass!4")
        self.app_path = str(PROJECT_DIR / "streamlit_app.py")

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _upload_with_ledger(self, filename, content: bytes):
        meta = storage.store_record(
            self.patient["id"],
            filename,
            content,
            record_type="Blood Test",
            log_ledger=True,
        )
        ok_req, _ = db.request_access(meta["id"], self.patient["id"], self.doc_with_access["id"])
        self.assertTrue(ok_req)
        perm = db.get_pending_requests(self.patient["id"])[0]
        self.assertTrue(
            db.update_permission(perm["id"], "approved", patient_id=self.patient["id"], duration_hours=24)
        )
        perm_approved = [p for p in db.get_permissions(doctor_id=self.doc_with_access["id"]) if p["record_id"] == meta["id"]][0]
        return meta, perm_approved

    def test_upload_writes_both_hashes_and_detects_file_db_missing_and_ledger_tampering(self):
        plaintext = b"CONFIDENTIAL_PATIENT_RECORD_VALUE_123"
        meta, perm_approved = self._upload_with_ledger("labs.txt", plaintext)

        # Ledger commitment records both file_hash and encrypted_file_hash
        commitments = audit.get_record_ledger_commitments()
        self.assertIn(meta["id"], commitments)
        self.assertEqual(commitments[meta["id"]]["file_hash"], meta["hash"])
        self.assertEqual(commitments[meta["id"]]["encrypted_file_hash"], meta["encrypted_hash"])

        clean = storage.inspect_record_integrity(meta["id"])
        self.assertTrue(clean["valid"], clean["summary"])

        # 1. Test modified DB value (file untouched, file_hash altered in SQLite)
        rec = db.get_record(meta["id"])
        con = db.connect()
        try:
            con.execute("UPDATE records SET file_hash=? WHERE id=?", ("0" * 64, meta["id"]))
            con.commit()
        finally:
            con.close()

        db_tampered = storage.inspect_record_integrity(meta["id"])
        self.assertFalse(db_tampered["valid"])
        self.assertTrue(any("ledger commitment" in r.lower() or "database" in r.lower() for r in db_tampered["reasons"]))
        self.assertIsNone(
            storage.retrieve_record(meta["id"], user=self.patient, required_role="patient")
        )
        self.assertIsNone(
            storage.retrieve_record(meta["id"], user=self.doc_with_access, permission=perm_approved, required_role="doctor")
        )
        # Same DB mismatch checked twice creates only one alert per affected user/role
        self.assertEqual(
            len([a for a in db.get_alerts_for_role("patient", user_id=self.patient["id"]) if a["category"] == "TAMPER_DETECTED"]),
            1,
        )
        self.assertEqual(
            len([a for a in db.get_alerts_for_role("doctor", user_id=self.doc_with_access["id"]) if a["category"] == "TAMPER_DETECTED"]),
            1,
        )
        self.assertEqual(
            len([a for a in db.get_alerts_for_role("doctor", user_id=self.doc_no_access["id"]) if a["category"] == "TAMPER_DETECTED"]),
            0,
        )

        # Acknowledge Problem 1 alerts before testing Problem 2 (altered encrypted file)
        for role_name, uid in (
            ("patient", self.patient["id"]),
            ("doctor", self.doc_with_access["id"]),
            ("auditor", "AUD1"),
            ("admin", "ADM1"),
        ):
            for alert_row in db.get_alerts_for_role(role_name, user_id=uid):
                db.acknowledge_alert(alert_row["id"], uid, role_name)

        # Restore DB file_hash cleanly for next test case
        con = db.connect()
        try:
            con.execute("UPDATE records SET file_hash=? WHERE id=?", (rec["file_hash"], meta["id"]))
            con.commit()
        finally:
            con.close()
        self.assertTrue(storage.inspect_record_integrity(meta["id"])["valid"])

        # 2. Test altered encrypted file on disk + deduplicated alerts across roles
        enc_path = Path(rec["filepath"])
        enc_bytes = enc_path.read_bytes()
        enc_path.write_bytes(enc_bytes + b"TAMPERED_COPY_TEST")

        scan1 = storage.run_integrity_scan(actor_id="HOST_MONITOR", update_timestamp=True)
        self.assertEqual(scan1["tampered_count"], 1)

        pat_alerts = db.get_alerts_for_role("patient", user_id=self.patient["id"])
        doc_alerts = db.get_alerts_for_role("doctor", user_id=self.doc_with_access["id"])
        other_doc_alerts = db.get_alerts_for_role("doctor", user_id=self.doc_no_access["id"])
        aud_alerts = db.get_alerts_for_role("auditor")
        host_alerts = db.get_alerts_for_role("admin")

        self.assertEqual(len([a for a in pat_alerts if a["category"] == "TAMPER_DETECTED"]), 1)
        self.assertEqual(len([a for a in doc_alerts if a["category"] == "TAMPER_DETECTED"]), 1)
        self.assertEqual(len([a for a in other_doc_alerts if a["category"] == "TAMPER_DETECTED"]), 0)
        self.assertEqual(len([a for a in aud_alerts if a["category"] == "TAMPER_DETECTED"]), 1)
        self.assertEqual(len([a for a in host_alerts if a["category"] == "TAMPER_DETECTED"]), 1)

        # Running scheduled scan again does NOT create repeat alerts or duplicate failure logs
        audit_fail_count_before = sum(
            1 for log in db.get_audit_logs() if log["event"] == "INTEGRITY_CHECK_FAILED"
        )
        storage.run_integrity_scan(actor_id="HOST_MONITOR", update_timestamp=True)
        audit_fail_count_after = sum(
            1 for log in db.get_audit_logs() if log["event"] == "INTEGRITY_CHECK_FAILED"
        )
        self.assertEqual(audit_fail_count_before, audit_fail_count_after)
        self.assertEqual(
            len([a for a in db.get_alerts_for_role("auditor") if a["category"] == "TAMPER_DETECTED"]),
            1,
        )

        # 3. Test missing encrypted file
        enc_path.unlink()
        missing_res = storage.inspect_record_integrity(meta["id"])
        self.assertFalse(missing_res["valid"])
        self.assertTrue(any("missing" in r.lower() for r in missing_res["reasons"]))

        # 4. Test broken ledger entry
        con = db.connect()
        try:
            con.execute("UPDATE ledger SET event='FORGED_EVENT' WHERE id=1")
            con.commit()
        finally:
            con.close()
        ledger_res = audit.verify_ledger()
        self.assertFalse(ledger_res["valid"])
        broken_res = storage.inspect_record_integrity(meta["id"])
        self.assertFalse(broken_res["valid"])
        self.assertTrue(any("ledger" in r.lower() for r in broken_res["reasons"]))

    def test_auditor_dashboard_summary_filters_exports_and_tamper_alerts_read_only(self):
        secret_text = "ULTRA_SECRET_PATIENT_BLOOD_MARKER_999"
        meta, _ = self._upload_with_ledger("secret_blood.txt", secret_text.encode("utf-8"))

        # Simulate failed login + denied access + tampered copy on a separate record copy
        db.authenticate_with_status("alice_p4", "WrongPassword!")
        audit.log_event(self.patient["id"], "PASSWORD_LOGIN_FAILED", "Wrong password")
        audit.log_event(self.doc_no_access["id"], "ACCESS_DENIED", "Unauthorized access attempt")

        rec = db.get_record(meta["id"])
        Path(rec["filepath"]).write_bytes(Path(rec["filepath"]).read_bytes() + b"CORRUPT")
        storage.run_integrity_scan(actor_id="HOST_MONITOR", update_timestamp=True)

        at_aud = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_aud.button(key="select_role_auditor").click().run()
        at_aud.text_input(key="login_username").set_value("eve_aud4")
        at_aud.text_input(key="login_password").set_value("AudPass!4")
        at_aud.form_submit_button[0].click().run()
        aud_secret = at_aud.session_state["pending_totp_secret"]
        at_aud.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(aud_secret).now())
        at_aud.form_submit_button[0].click().run()
        self.assertFalse(at_aud.exception)

        # Auditor sees summary metrics, search/filter controls, and verify buttons
        metric_labels = [m.label for m in at_aud.metric]
        self.assertIn("Total records", metric_labels)
        self.assertIn("Ledger status", metric_labels)
        self.assertIn("Failed logins", metric_labels)
        self.assertIn("Denied access attempts", metric_labels)

        # Verify all records & verify ledger buttons work and update check timestamps
        at_aud.button(key="auditor_verify_all_records_btn").click().run()
        self.assertFalse(at_aud.exception)
        self.assertIsNotNone(db.get_system_state("last_records_check_at"))

        at_aud.button(key="auditor_verify_ledger_btn").click().run()
        self.assertFalse(at_aud.exception)
        self.assertIsNotNone(db.get_system_state("last_ledger_check_at"))

        # Search and filter controls preserve values and render without errors
        at_aud.text_input(key="auditor_log_search").set_value("ACCESS_DENIED")
        at_aud.selectbox(key="auditor_log_event_filter").select("ACCESS_DENIED").run()
        self.assertFalse(at_aud.exception)
        self.assertEqual(at_aud.text_input(key="auditor_log_search").value, "ACCESS_DENIED")

        # Auditor NEVER sees plaintext medical file contents
        all_ui_text = "\n".join(
            [
                *(m.value for m in at_aud.markdown),
                *(e.value for e in at_aud.error),
                *(w.value for w in at_aud.warning),
                *(i.value for i in at_aud.info),
            ]
        )
        self.assertNotIn(secret_text, all_ui_text)

    def test_patient_revoke_requires_confirmation_and_supports_cancel(self):
        _, perm_approved = self._upload_with_ledger("consent_test.txt", b"Patient note ok")

        at_p = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_p.button(key="select_role_patient").click().run()
        at_p.text_input(key="login_username").set_value("alice_p4")
        at_p.text_input(key="login_password").set_value("AlicePass!4")
        at_p.form_submit_button[0].click().run()
        self.assertFalse(at_p.exception)

        # Click Revoke -> shows Confirm Revoke & Cancel; Cancel keeps access active
        at_p.button(key=f"revoke_{perm_approved['id']}").click().run()
        self.assertTrue(any("Confirm revocation" in w.value for w in at_p.warning))
        at_p.button(key=f"cancel_revoke_{perm_approved['id']}").click().run()
        self.assertEqual(len(db.get_active_permissions(self.patient["id"])), 1)

        # Click Revoke -> Confirm Revoke revokes access cleanly with status message
        at_p.button(key=f"revoke_{perm_approved['id']}").click().run()
        at_p.button(key=f"confirm_revoke_{perm_approved['id']}").click().run()
        self.assertFalse(at_p.exception)
        self.assertEqual(db.get_active_permissions(self.patient["id"]), [])
        self.assertTrue(any("Revoked" in s.value for s in at_p.success))


if __name__ == "__main__":
    unittest.main()
