"""Phase 1 tests: SQLite WAL concurrency, backup/restore integrity, and Host guide."""

import concurrent.futures
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import backup_restore
import modules.audit as audit
import modules.database as db
import modules.security as sec
import modules.storage as storage


class Phase1ConcurrencyAndBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="ehr_phase1_"))
        self.orig_db = db.DB_PATH
        self.orig_key = sec.KEY_PATH
        self.orig_upload = storage.UPLOAD_DIR
        self.orig_root = db.ROOT
        db.ROOT = self.tmp_dir
        db.DB_PATH = self.tmp_dir / "database" / "ehr.db"
        sec.KEY_PATH = self.tmp_dir / "database" / "encryption.key"
        storage.UPLOAD_DIR = self.tmp_dir / "uploads"
        db.init_db()

    def tearDown(self):
        db.ROOT = self.orig_root
        db.DB_PATH = self.orig_db
        sec.KEY_PATH = self.orig_key
        storage.UPLOAD_DIR = self.orig_upload
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_sqlite_wal_and_busy_timeout_configured(self):
        con = db.connect()
        try:
            mode = con.execute("PRAGMA journal_mode").fetchone()[0]
            timeout = con.execute("PRAGMA busy_timeout").fetchone()[0]
        finally:
            con.close()

        self.assertEqual(str(mode).lower(), "wal")
        self.assertGreaterEqual(int(timeout), 30000)

    def test_concurrent_users_writes_and_ledger_integrity(self):
        ok, doc_id = db.create_staff_user("Dr. Concurrent", "doc_conc", "StrongPass!1", "doctor")
        self.assertTrue(ok)

        def worker(idx: int):
            ok_p, pid = db.register_patient(
                f"Patient {idx}", f"pat_conc_{idx}", "StrongPass!1"
            )
            if not ok_p:
                raise AssertionError(f"Patient registration failed: {pid}")
            stored = storage.store_record(
                pid, f"note_{idx}.txt", f"Medical note {idx}".encode("utf-8")
            )
            audit.log_event(pid, "RECORD_UPLOADED", f"Record ID: {stored['id']}")
            ok_req, msg = db.request_access(stored["id"], pid, doc_id)
            if not ok_req:
                raise AssertionError(f"Request access failed: {msg}")
            audit.log_event(doc_id, "ACCESS_REQUESTED", f"Record ID: {stored['id']}")
            return pid, stored["id"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(12)))

        self.assertEqual(len({pid for pid, _ in results}), 12)
        self.assertEqual(len(db.get_all_records()), 12)
        self.assertEqual(len(db.get_permissions(doctor_id=doc_id)), 12)

        ledger_status = audit.verify_ledger()
        self.assertTrue(ledger_status["valid"], ledger_status["message"])
        self.assertEqual(ledger_status["total_entries"], 24)

    def test_backup_verify_tamper_detection_and_restore(self):
        ok, pid = db.register_patient("Backup Patient", "pat_bak", "BackupPass!1")
        self.assertTrue(ok)
        stored = storage.store_record(pid, "xray.txt", b"Chest X-Ray Normal")
        audit.log_event(pid, "RECORD_UPLOADED", f"Record ID: {stored['id']}")

        backup_dir = backup_restore.create_backup(self.tmp_dir / "backups")
        valid, msg = backup_restore.verify_backup(backup_dir)
        self.assertTrue(valid, msg)

        # Tampering a backed-up file must fail verify_backup
        tampered_backup = self.tmp_dir / "backups" / "tampered_copy"
        shutil.copytree(backup_dir, tampered_backup)
        (tampered_backup / "ehr.db").write_bytes(b"corrupted")
        ok_tamper, _ = backup_restore.verify_backup(tampered_backup)
        self.assertFalse(ok_tamper)

        # Wipe live state and restore from valid backup
        db.DB_PATH.unlink()
        sec.KEY_PATH.unlink()
        for f in storage.UPLOAD_DIR.iterdir():
            f.unlink()

        safety_dir = backup_restore.restore_backup(backup_dir, safety_backup=False)
        self.assertIsNone(safety_dir)

        user = db.authenticate("pat_bak", "BackupPass!1")
        self.assertIsNotNone(user)
        self.assertTrue(storage.verify_record(stored["id"]))
        self.assertEqual(
            storage.retrieve_record(stored["id"], user=user, required_role="patient"),
            b"Chest X-Ray Normal",
        )
        self.assertTrue(audit.verify_ledger()["valid"])

    def test_host_script_and_app_guide(self):
        ps1 = (PROJECT_DIR / "start_host.ps1").read_text(encoding="utf-8")
        self.assertNotIn("--server.address 0.0.0.0", ps1)
        self.assertIn("tailscale", ps1.lower())
        self.assertIn("127.0.0.1", ps1)

        gitignore = (PROJECT_DIR / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("backups/", gitignore)

        at = AppTest.from_file(str(PROJECT_DIR / "streamlit_app.py"), default_timeout=10).run()
        self.assertFalse(at.exception)
        guide_text = "\n".join(m.value for m in at.markdown)
        self.assertIn("Tailscale", guide_text)
        self.assertIn("Host must stay powered on and online", guide_text)


if __name__ == "__main__":
    unittest.main()
