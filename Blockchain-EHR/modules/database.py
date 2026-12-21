import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "database" / "ehr.db"


def connect():
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def _session():
    con = connect()
    try:
        with con:
            yield con
    finally:
        con.close()


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 200000
    ).hex()
    return salt + ":" + hashed


def verify_password(password, stored):
    if not password or not stored or ":" not in stored:
        return False
    salt, _ = stored.split(":", 1)
    return secrets.compare_digest(
        hash_password(password, salt), stored
    )


def init_db():
    with _session() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS records (
            id TEXT PRIMARY KEY,
            patient_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            filepath TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            cid TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT NOT NULL,
            patient_id TEXT NOT NULL,
            doctor_id TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(record_id, doctor_id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            event TEXT NOT NULL,
            details TEXT,
            timestamp TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event TEXT NOT NULL,
            data TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            previous_hash TEXT,
            entry_hash TEXT NOT NULL
        );
        """)

        demo_users = [
            ("D001", "Demo Doctor", "doctor", "doctor123", "doctor"),
            ("A001", "Demo Auditor", "auditor", "auditor123", "auditor"),
            ("ADM001", "System Admin", "admin", "admin123", "admin"),
        ]

        for uid, name, username, password, role in demo_users:
            existing = con.execute(
                "SELECT id FROM users WHERE username=?", (username,)
            ).fetchone()
            if not existing:
                con.execute(
                    """INSERT INTO users
                    VALUES (?, ?, ?, ?, ?)""",
                    (uid, name, username, hash_password(password), role)
                )


def register_patient(name, username, password):
    clean_name = (name or "").strip()
    clean_username = (username or "").strip()

    if not clean_name or not clean_username or not password:
        return False, "Name, username, and password are required."

    with _session() as con:
        if con.execute(
            "SELECT id FROM users WHERE username=?", (clean_username,)
        ).fetchone():
            return False, "Username already exists."

        count = con.execute(
            "SELECT COUNT(*) FROM users WHERE role='patient'"
        ).fetchone()[0]

        index = count + 1
        patient_id = f"P{index:03d}"
        while con.execute(
            "SELECT id FROM users WHERE id=?", (patient_id,)
        ).fetchone():
            index += 1
            patient_id = f"P{index:03d}"

        try:
            con.execute(
                "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
                (
                    patient_id,
                    clean_name,
                    clean_username,
                    hash_password(password),
                    "patient",
                ),
            )
            return True, patient_id
        except sqlite3.Error as e:
            return False, str(e)


def authenticate(username, password):
    clean_username = (username or "").strip()
    if not clean_username or not password:
        return None

    with _session() as con:
        user = con.execute(
            "SELECT * FROM users WHERE username=?", (clean_username,)
        ).fetchone()

        if user and verify_password(password, user["password_hash"]):
            result = dict(user)
            result.pop("password_hash", None)
            return result

    return None


def get_user(user_id):
    with _session() as con:
        row = con.execute(
            "SELECT id, full_name, username, role FROM users WHERE id=?",
            (user_id,)
        ).fetchone()
        return dict(row) if row else None


def get_all_patients():
    with _session() as con:
        rows = con.execute(
            "SELECT id, full_name FROM users WHERE role='patient' ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


def add_record(record_id, patient_id, filename, filepath, file_hash, cid):
    with _session() as con:
        con.execute(
            """INSERT INTO records
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                record_id,
                patient_id,
                filename,
                filepath,
                file_hash,
                cid,
                datetime.now().isoformat(),
            ),
        )


def get_record(record_id):
    with _session() as con:
        row = con.execute(
            "SELECT * FROM records WHERE id=?", (record_id,)
        ).fetchone()
        return dict(row) if row else None


def get_patient_records(patient_id):
    with _session() as con:
        rows = con.execute(
            "SELECT * FROM records WHERE patient_id=? ORDER BY created_at DESC",
            (patient_id,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_all_records():
    with _session() as con:
        rows = con.execute(
            "SELECT id, patient_id, filename, cid, created_at FROM records ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def request_access(record_id, patient_id, doctor_id):
    with _session() as con:
        existing = con.execute(
            """SELECT id, status FROM permissions
            WHERE record_id=? AND doctor_id=?""",
            (record_id, doctor_id)
        ).fetchone()

        if existing:
            return False, "A request or permission already exists."

        con.execute(
            """INSERT INTO permissions
            (record_id, patient_id, doctor_id, status, created_at)
            VALUES (?, ?, ?, 'pending', ?)""",
            (record_id, patient_id, doctor_id, datetime.now().isoformat())
        )
        return True, "Access request submitted."


def get_permissions(patient_id=None, doctor_id=None):
    query = """
        SELECT p.*, r.filename
        FROM permissions p
        JOIN records r ON p.record_id=r.id
        WHERE 1=1
    """
    params = []

    if patient_id:
        query += " AND p.patient_id=?"
        params.append(patient_id)

    if doctor_id:
        query += " AND p.doctor_id=?"
        params.append(doctor_id)

    query += " ORDER BY p.created_at DESC, p.id DESC"

    with _session() as con:
        rows = con.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def update_permission(permission_id, status):
    if status not in ("approved", "denied", "revoked"):
        return False

    with _session() as con:
        cur = con.execute(
            "UPDATE permissions SET status=? WHERE id=?",
            (status, permission_id)
        )
    return cur.rowcount > 0


def has_access(record_id, doctor_id):
    with _session() as con:
        row = con.execute(
            """SELECT id FROM permissions
            WHERE record_id=? AND doctor_id=? AND status='approved'""",
            (record_id, doctor_id)
        ).fetchone()
        return row is not None


def add_audit(actor, event, details=""):
    with _session() as con:
        con.execute(
            """INSERT INTO audit_logs
            (actor, event, details, timestamp)
            VALUES (?, ?, ?, ?)""",
            (actor, event, details, datetime.now().isoformat())
        )


def get_audit_logs():
    with _session() as con:
        rows = con.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def add_ledger_entry(event, data):
    with _session() as con:
        previous = con.execute(
            "SELECT entry_hash FROM ledger ORDER BY id DESC LIMIT 1"
        ).fetchone()

        previous_hash = previous["entry_hash"] if previous else "GENESIS"

        timestamp = datetime.now().isoformat()
        payload = json.dumps(
            [event, data, timestamp, previous_hash],
            sort_keys=True
        )
        entry_hash = hashlib.sha256(payload.encode()).hexdigest()

        con.execute(
            """INSERT INTO ledger
            (event, data, timestamp, previous_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?)""",
            (event, data, timestamp, previous_hash, entry_hash)
        )


def get_ledger():
    with _session() as con:
        rows = con.execute(
            "SELECT * FROM ledger ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def verify_ledger():
    with _session() as con:
        rows = con.execute(
            "SELECT * FROM ledger ORDER BY id"
        ).fetchall()

    previous_hash = "GENESIS"

    for row in rows:
        if not secrets.compare_digest(row["previous_hash"], previous_hash):
            return False

        payload = json.dumps(
            [row["event"], row["data"], row["timestamp"],
             row["previous_hash"]],
            sort_keys=True
        )
        expected = hashlib.sha256(payload.encode()).hexdigest()

        if not secrets.compare_digest(expected, row["entry_hash"]):
            return False

        previous_hash = row["entry_hash"]

    return True
