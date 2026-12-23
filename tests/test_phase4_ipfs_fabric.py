"""Phase 4 tests: Pinata IPFS encrypted-only storage, Fabric gateway hook, and honest UI labels."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import modules.audit as audit
import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase4IpfsAndFabricTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase4_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

        assert db.register_patient("IPFS Patient", "pat_ipfs", "PatPass!1")[0]
        assert db.create_staff_user("Host One", "host_p4", "HostPass!1", "admin")[0]
        self.pat = db.authenticate("pat_ipfs", "PatPass!1")
        self.app_path = str(PROJECT_DIR / "streamlit_app.py")

    def tearDown(self):
        for key in ("PINATA_JWT", "PINATA_GATEWAY_URL", "FABRIC_GATEWAY_URL", "FABRIC_API_TOKEN"):
            os.environ.pop(key, None)
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_unconfigured_status_reports_local_honestly(self):
        os.environ.pop("PINATA_JWT", None)
        os.environ.pop("FABRIC_GATEWAY_URL", None)

        st_status = storage.get_storage_status()
        self.assertFalse(st_status["pinata_configured"])
        self.assertIn("Local Encrypted Storage", st_status["backend"])

        bc_status = audit.get_blockchain_status()
        self.assertFalse(bc_status["fabric_configured"])
        self.assertFalse(bc_status["fabric_reachable"])
        self.assertIn("Local SQLite Hash Chain", bc_status["backend"])

        stored = storage.store_record("P001", "local.txt", b"Local only")
        self.assertTrue(stored["cid"].startswith("LOCAL-"))
        self.assertEqual(stored["storage_backend"], "local_encrypted")

    def test_pinata_upload_sends_only_encrypted_bytes_and_gateway_decrypts(self):
        os.environ["PINATA_JWT"] = "test-pinata-jwt-token"
        plaintext = b"Sensitive patient cardiology report 2026"
        fake_cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
        captured = {}

        def fake_post(url, headers=None, files=None, data=None, timeout=None):
            captured["url"] = url
            captured["file_tuple"] = files["file"]
            captured["metadata"] = data["pinataMetadata"]
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = {"IpfsHash": fake_cid}
            return resp

        with patch("modules.storage.requests.post", side_effect=fake_post):
            res = storage.store_record("P001", "cardio.txt", plaintext)

        self.assertEqual(res["cid"], fake_cid)
        self.assertEqual(res["storage_backend"], "pinata_ipfs")
        uploaded_name, uploaded_bytes, _ = captured["file_tuple"]
        self.assertTrue(uploaded_name.endswith(".enc"))
        self.assertNotIn(plaintext, uploaded_bytes)
        self.assertNotIn("cardio.txt", captured["metadata"])

        # Remove local cached .enc so retrieve_record must fetch from Pinata gateway
        Path(db.get_record(res["id"])["filepath"]).unlink()

        def fake_get(url, headers=None, timeout=None):
            resp = MagicMock()
            resp.status_code = 200
            resp.content = uploaded_bytes
            return resp

        with patch("modules.storage.requests.get", side_effect=fake_get):
            self.assertTrue(storage.verify_record(res["id"]))
            fetched = storage.retrieve_record(res["id"], user=self.pat, required_role="patient")
            self.assertEqual(fetched, plaintext)

        # Tampered gateway payload must be rejected
        def fake_tampered_get(url, headers=None, timeout=None):
            resp = MagicMock()
            resp.status_code = 200
            resp.content = uploaded_bytes + b"TAMPER"
            return resp

        with patch("modules.storage.requests.get", side_effect=fake_tampered_get):
            self.assertFalse(storage.verify_record(res["id"]))
            self.assertIsNone(
                storage.retrieve_record(res["id"], user=self.pat, required_role="patient")
            )

    def test_fabric_gateway_hook_submits_without_secrets(self):
        os.environ["FABRIC_GATEWAY_URL"] = "http://127.0.0.1:4000"
        posted = {}

        def fake_post(url, headers=None, json=None, timeout=None):
            posted["url"] = url
            posted["json"] = json
            resp = MagicMock()
            resp.status_code = 201
            resp.json.return_value = {"tx_id": "fabric-tx-001"}
            return resp

        with patch("modules.audit.requests.post", side_effect=fake_post):
            res = audit.log_event("P001", "RECORD_UPLOADED", "Record ID: R001")

        self.assertEqual(res.get("fabric_tx_id"), "fabric-tx-001")
        self.assertEqual(posted["url"], "http://127.0.0.1:4000/transactions")
        self.assertEqual(posted["json"]["function"], "RecordAuditEvent")

    def test_ui_host_displays_honest_backend_status(self):
        import pyotp

        at = AppTest.from_file(self.app_path, default_timeout=10).run()
        at.button(key="select_role_admin").click().run()
        at.text_input(key="login_username").set_value("host_p4")
        at.text_input(key="login_password").set_value("HostPass!1")
        at.form_submit_button[0].click().run()
        secret = at.session_state["pending_totp_secret"]
        at.text_input(key="mandatory_enroll_totp_input").set_value(pyotp.TOTP(secret).now())
        at.form_submit_button[0].click().run()
        self.assertFalse(at.exception)

        info_text = "\n".join(i.value for i in at.info)
        self.assertIn("Pinata not configured", info_text)
        self.assertIn("Hyperledger Fabric not configured", info_text)


if __name__ == "__main__":
    unittest.main()
