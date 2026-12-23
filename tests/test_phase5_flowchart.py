"""Phase 5 tests: ZKP verification, emergency break-glass, hybrid trust, AI risk, AGASA, alerts."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import pyotp
from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.agasa as agasa
import modules.ai_predictor as ai_predictor
import modules.audit as audit
import modules.cadac as cadac
import modules.database as db
import modules.notifications as notifications
import modules.security as sec
import modules.storage as storage
import modules.trust_engine as trust_engine
import modules.zkp as zkp


class Phase5FlowchartTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase5_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

        assert db.register_patient("Patient Five", "pat5", "PatPass!5")[0]
        assert db.create_staff_user("Doctor Five", "doc5", "DocPass!5", "doctor")[0]
        assert db.create_staff_user("Auditor Five", "aud5", "AudPass!5", "auditor")[0]
        assert db.create_staff_user("Host Five", "host5", "HostPass!5", "admin")[0]

        self.pat = db.authenticate("pat5", "PatPass!5")
        self.doc = db.authenticate("doc5", "DocPass!5")
        self.rec_meta = storage.store_record(
            "P001", "cardiac.csv", b"hr,bp\n72,120/80\n", record_type="Blood Test"
        )
        self.record = db.get_record(self.rec_meta["id"])
        self.app_path = str(PROJECT_DIR / "streamlit_app.py")

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_schnorr_zkp_and_record_commitment(self):
        priv, pub = zkp.generate_zkp_keypair()
        proof = zkp.create_schnorr_proof(priv, pub, "auth:P001")
        ok, _ = zkp.verify_schnorr_proof(pub, proof, "auth:P001")
        self.assertTrue(ok)

        # Wrong context or tampered proof fails
        ok_ctx, _ = zkp.verify_schnorr_proof(pub, proof, "auth:D001")
        self.assertFalse(ok_ctx)
        bad_proof = {**proof, "s": "1"}
        ok_bad, _ = zkp.verify_schnorr_proof(pub, bad_proof, "auth:P001")
        self.assertFalse(ok_bad)

        # DB-backed identity ZKP verification
        ok_db, _, _ = db.verify_user_zkp_identity("D001", "treatment:D001")
        self.assertTrue(ok_db)

        # Record commitment
        comm = zkp.create_record_commitment(self.rec_meta["hash"])
        self.assertTrue(
            zkp.verify_record_commitment(self.rec_meta["hash"], comm["commitment"], comm["blinding"])
        )
        self.assertFalse(
            zkp.verify_record_commitment("0" * 64, comm["commitment"], comm["blinding"])
        )

    def test_hybrid_trust_ai_prediction_and_agasa(self):
        healthy_tel = {
            "totp_enabled": True,
            "totp_enrolled": True,
            "password_failed_attempts": 0,
            "otp_failed_attempts": 0,
            "approved_permissions": 5,
            "denied_permissions": 0,
            "revoked_permissions": 0,
            "expired_permissions": 0,
            "emergency_accesses": 0,
            "record_retrievals": 5,
            "denied_audit_events": 0,
        }
        risky_tel = {
            "totp_enabled": False,
            "totp_enrolled": False,
            "password_failed_attempts": 4,
            "otp_failed_attempts": 2,
            "approved_permissions": 1,
            "denied_permissions": 4,
            "revoked_permissions": 2,
            "expired_permissions": 0,
            "emergency_accesses": 5,
            "record_retrievals": 2,
            "denied_audit_events": 6,
        }

        ht_good = trust_engine.compute_hybrid_trust(healthy_tel, zkp_verified=True)
        ht_bad = trust_engine.compute_hybrid_trust(risky_tel, zkp_verified=False, integrity_verified=False)
        self.assertGreater(ht_good["hybrid_trust_score"], ht_bad["hybrid_trust_score"])
        self.assertEqual(ht_good["trust_level"], "HIGH")
        self.assertEqual(ht_bad["trust_level"], "LOW")

        ai_good = ai_predictor.predict_access_risk(healthy_tel, ht_good["hybrid_trust_score"])
        ai_bad = ai_predictor.predict_access_risk(risky_tel, ht_bad["hybrid_trust_score"])
        self.assertEqual(ai_good["risk_level"], "LOW")
        self.assertEqual(ai_bad["risk_level"], "HIGH")
        self.assertIn("synthetic", ai_good["model_note"].lower())

        opt_local = agasa.agasa_optimize(
            hybrid_trust=ht_good["hybrid_trust_score"],
            urgency="normal",
            file_size_kb=50.0,
            resource_availability=0.95,
            pinata_configured=False,
            ai_risk_probability=ai_good["risk_probability"],
        )
        self.assertEqual(opt_local["recommended_strategy"], "local_encrypted")

        opt_pinata = agasa.agasa_optimize(
            hybrid_trust=ht_good["hybrid_trust_score"],
            urgency="high",
            file_size_kb=50.0,
            resource_availability=0.95,
            pinata_configured=True,
            ai_risk_probability=ai_good["risk_probability"],
        )
        self.assertEqual(opt_pinata["recommended_strategy"], "pinata_ipfs_and_cache")

    def test_emergency_access_break_glass_cadac_and_alerts_ui(self):
        # Doctor logs in (mandatory 2FA) and triggers Emergency Break-Glass Access
        at_d = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_d.button(key="select_role_doctor").click().run()
        at_d.text_input(key="login_username").set_value("doc5")
        at_d.text_input(key="login_password").set_value("DocPass!5")
        at_d.form_submit_button[0].click().run()
        doc_secret = at_d.session_state["pending_totp_secret"]
        at_d.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(doc_secret).now())
        at_d.form_submit_button[0].click().run()
        self.assertFalse(at_d.exception)

        # Too-short justification must fail
        at_d.text_area(key="doctor_emg_reason").set_value("urgent")
        at_d.button(key="doctor_emg_btn").click().run()
        self.assertTrue(at_d.error)

        # Valid justification grants 1h break-glass access, decrypts CSV, logs, and broadcasts alerts
        at_d.text_area(key="doctor_emg_reason").set_value("Patient arrived unconscious in ER cardiac unit")
        at_d.button(key="doctor_emg_btn").click().run()
        self.assertFalse(at_d.exception)
        self.assertTrue(any("Emergency access granted" in s.value for s in at_d.success))
        self.assertTrue(any("hr,bp" in ta.value for ta in at_d.text_area))

        # Verify alerts were broadcast to patient, auditor, and admin
        for role_name, uid in (("patient", "P001"), ("auditor", None), ("admin", None)):
            alerts = db.get_alerts_for_role(role_name, user_id=uid)
            self.assertTrue(
                any(a["category"] == "EMERGENCY_ACCESS" and a["severity"] == "CRITICAL" for a in alerts),
                f"Missing EMERGENCY_ACCESS alert for {role_name}",
            )

        # Patient logs in, sees alert & acknowledges it, and revokes emergency access
        at_p = AppTest.from_file(self.app_path, default_timeout=10).run()
        at_p.button(key="select_role_patient").click().run()
        at_p.text_input(key="login_username").set_value("pat5")
        at_p.text_input(key="login_password").set_value("PatPass!5")
        at_p.form_submit_button[0].click().run()
        self.assertFalse(at_p.exception)
        self.assertTrue(any("EMERGENCY_ACCESS" in e.value for e in at_p.error))

        pat_alert = db.get_alerts_for_role("patient", user_id="P001")[0]
        at_p.button(key=f"ack_alert_patient_{pat_alert['id']}").click().run()
        self.assertFalse(at_p.exception)
        self.assertEqual(db.get_alerts_for_role("patient", user_id="P001"), [])

        emg = db.get_all_emergency_accesses(patient_id="P001")[0]
        at_p.button(key=f"revoke_emg_patient_{emg['id']}").click().run()
        self.assertFalse(at_p.exception)
        self.assertIsNone(db.get_active_emergency_access(self.record["id"], "D001"))

        # Verify ledger integrity holds across all Phase 5 events
        self.assertTrue(audit.verify_ledger()["valid"])

    def test_external_email_and_sms_alert_broadcasting_and_user_contacts(self):
        # Honest unconfigured status by default
        with patch.dict(os.environ, {}, clear=False):
            for k in (
                "SMTP_HOST",
                "SMTP_USER",
                "SMTP_FROM",
                "TWILIO_ACCOUNT_SID",
                "TWILIO_AUTH_TOKEN",
                "TWILIO_FROM_NUMBER",
            ):
                os.environ.pop(k, None)
            st_off = notifications.get_external_alert_status()
            self.assertFalse(st_off["any_configured"])
            self.assertIn("not configured", st_off["backend"].lower())

        # Patient & Host save notification contacts
        ok_p, _ = db.update_user_notification_contacts(
            "P001", email="patient@example.com", phone="+15550001111"
        )
        ok_h, _ = db.update_user_notification_contacts(
            "A001", email="host@example.com", phone=None
        )
        self.assertTrue(ok_p)
        self.assertTrue(ok_h)

        # Mock SMTP server + Twilio POST and trigger a CRITICAL alert
        sent_emails = []
        mock_smtp_instance = MagicMock()
        mock_smtp_instance.__enter__.return_value = mock_smtp_instance
        mock_smtp_instance.send_message.side_effect = lambda msg: sent_emails.append(msg)

        mock_twilio_resp = MagicMock()
        mock_twilio_resp.status_code = 201
        sent_sms = []

        def fake_post(url, auth=None, data=None, timeout=None):
            sent_sms.append({"url": url, "to": data["To"], "body": data["Body"]})
            return mock_twilio_resp

        with patch.dict(
            os.environ,
            {
                "SMTP_HOST": "smtp.example.com",
                "SMTP_PORT": "587",
                "SMTP_USER": "alerts@example.com",
                "SMTP_PASSWORD": "app-password-not-logged",
                "SMTP_FROM": "alerts@example.com",
                "TWILIO_ACCOUNT_SID": "AC123",
                "TWILIO_AUTH_TOKEN": "tok123",
                "TWILIO_FROM_NUMBER": "+15559990000",
            },
        ), patch("modules.notifications.smtplib.SMTP", return_value=mock_smtp_instance), patch(
            "modules.notifications.requests.post", side_effect=fake_post
        ):
            st_on = notifications.get_external_alert_status()
            self.assertTrue(st_on["email_configured"])
            self.assertTrue(st_on["sms_configured"])

            db.broadcast_alert(
                "CRITICAL",
                "TAMPER_DETECTED",
                ("patient", "auditor", "admin"),
                "Tamper detected on cardiac.csv (rec-123)",
                target_user_id="P001",
                record_id="rec-123",
                actor_id="HOST_MONITOR",
            )

        self.assertEqual({m["To"] for m in sent_emails}, {"patient@example.com", "host@example.com"})
        for msg in sent_emails:
            self.assertIn("TAMPER_DETECTED", msg["Subject"])
            self.assertNotIn("hr,bp", msg.get_content())
            self.assertNotIn("app-password-not-logged", msg.get_content())

        self.assertEqual(len(sent_sms), 1)
        self.assertEqual(sent_sms[0]["to"], "+15550001111")
        self.assertIn("TAMPER_DETECTED", sent_sms[0]["body"])
        self.assertNotIn("hr,bp", sent_sms[0]["body"])


if __name__ == "__main__":
    unittest.main()
