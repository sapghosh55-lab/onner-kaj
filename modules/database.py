import hashlib
import json
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from modules.authenticator import is_2fa_mandatory, is_lockout_active

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "database" / "ehr.db"
MAX_PASSWORD_ATTEMPTS = 5
PASSWORD_LOCKOUT_SECONDS = 300
DB_BUSY_TIMEOUT_MS = 30000
DB_CONNECT_TIMEOUT_SECONDS = 30.0
STAFF_ROLE_PREFIXES = {
    "doctor": "D",
    "auditor": "A",
    "admin": "ADM",
}

_DB_WRITE_LOCK = threading.RLock()


def connect():
    """Open a configured SQLite connection with concurrency-safe timeouts."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        DB_PATH,
        timeout=DB_CONNECT_TIMEOUT_SECONDS,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {DB_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def _db_session(write=False):
    """Context-managed DB session that serializes writes and always closes connections."""
    if write:
        _DB_WRITE_LOCK.acquire()
    con = connect()
    try:
        if write:
            con.execute("BEGIN IMMEDIATE")
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()
        if write:
            _DB_WRITE_LOCK.release()


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        200000,
    ).hex()
    return salt + ":" + hashed


def verify_password(password, stored):
    if not password or not stored or ":" not in stored:
        return False
    salt, _ = stored.split(":", 1)
    return secrets.compare_digest(
        hash_password(password, salt),
        stored,
    )


def _migrate_users_table(con):
    """Safely add 2FA and password/OTP rate-limiting columns to existing users table."""
    existing_cols = {
        row["name"]
        for row in con.execute("PRAGMA table_info(users)").fetchall()
    }
    migrations = [
        ("totp_secret_enc", "TEXT DEFAULT NULL"),
        ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("totp_enrolled", "INTEGER NOT NULL DEFAULT 0"),
        ("otp_failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("otp_locked_until", "TEXT DEFAULT NULL"),
        ("last_totp_timestep", "INTEGER DEFAULT NULL"),
        ("password_failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("password_locked_until", "TEXT DEFAULT NULL"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            con.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")


def _sanitize_user(row):
    """Return a user dict safe for session state without secrets or hashes."""
    if not row:
        return None
    keys = row.keys()
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "username": row["username"],
        "role": row["role"],
        "totp_enabled": bool(row["totp_enabled"]) if "totp_enabled" in keys else False,
        "totp_enrolled": bool(row["totp_enrolled"]) if "totp_enrolled" in keys else False,
        "otp_failed_attempts": int(row["otp_failed_attempts"] or 0) if "otp_failed_attempts" in keys else 0,
        "otp_locked_until": row["otp_locked_until"] if "otp_locked_until" in keys else None,
        "password_failed_attempts": int(row["password_failed_attempts"] or 0) if "password_failed_attempts" in keys else 0,
        "password_locked_until": row["password_locked_until"] if "password_locked_until" in keys else None,
    }


def init_db():
    with _DB_WRITE_LOCK:
        wal_con = connect()
        try:
            wal_con.execute("PRAGMA journal_mode = WAL")
        finally:
            wal_con.close()

    with _db_session(write=True) as con:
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

        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            password_verified INTEGER NOT NULL DEFAULT 1,
            otp_verified INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        """)

        _migrate_users_table(con)


def _next_role_id(con, role, prefix):
    count = con.execute(
        "SELECT COUNT(*) FROM users WHERE role=?",
        (role,),
    ).fetchone()[0]
    index = count + 1
    candidate = f"{prefix}{index:03d}"
    while con.execute("SELECT 1 FROM users WHERE id=?", (candidate,)).fetchone():
        index += 1
        candidate = f"{prefix}{index:03d}"
    return candidate


def has_user_with_role(role):
    clean_role = (role or "").strip().lower()
    if not clean_role:
        return False
    with _db_session(write=False) as con:
        row = con.execute(
            "SELECT 1 FROM users WHERE LOWER(role)=? LIMIT 1",
            (clean_role,),
        ).fetchone()
        return row is not None


def create_staff_user(full_name, username, password, role):
    """Create a doctor, auditor, or admin account with a chosen password."""
    clean_name = (full_name or "").strip()
    clean_username = (username or "").strip()
    clean_role = (role or "").strip().lower()

    if clean_role not in STAFF_ROLE_PREFIXES:
        return False, "Role must be doctor, auditor, or admin."
    if not clean_name or not clean_username:
        return False, "Full name and username are required."
    if not password or len(password) < 8:
        return False, "Password must contain at least 8 characters."

    with _db_session(write=True) as con:
        existing = con.execute(
            "SELECT id FROM users WHERE username=?",
            (clean_username,),
        ).fetchone()
        if existing:
            return False, "Username already exists."

        user_id = _next_role_id(con, clean_role, STAFF_ROLE_PREFIXES[clean_role])
        try:
            con.execute(
                """INSERT INTO users
                (id, full_name, username, password_hash, role)
                VALUES (?, ?, ?, ?, ?)""",
                (user_id, clean_name, clean_username, hash_password(password), clean_role),
            )
            return True, user_id
        except sqlite3.Error as e:
            return False, str(e)


def register_patient(name, username, password):
    clean_name = (name or "").strip()
    clean_username = (username or "").strip()
    if not clean_name or not clean_username or not password:
        return False, "Name, username, and password are required."

    with _db_session(write=True) as con:
        existing = con.execute(
            "SELECT id FROM users WHERE username=?",
            (clean_username,),
        ).fetchone()

        if existing:
            return False, "Username already exists"

        patient_id = _next_role_id(con, "patient", "P")

        try:
            con.execute(
                """INSERT INTO users
                (id, full_name, username, password_hash, role)
                VALUES (?, ?, ?, ?, ?)""",
                (patient_id, clean_name, clean_username, hash_password(password), "patient"),
            )
            return True, patient_id

        except sqlite3.Error as e:
            return False, str(e)


def authenticate_with_status(
    username,
    password,
    max_attempts=MAX_PASSWORD_ATTEMPTS,
    lockout_seconds=PASSWORD_LOCKOUT_SECONDS,
):
    """Verify credentials with persistent failed-password attempt limiting.

    Returns ``(user_dict_or_none, status_code, meta)`` where ``status_code``
    is ``"ok"``, ``"locked"``, or ``"invalid"``.
    """
    clean_username = (username or "").strip()
    if not clean_username or not password:
        return None, "invalid", {"attempts": 0, "max_attempts": max_attempts}

    now = datetime.now()
    with _db_session(write=True) as con:
        user = con.execute(
            "SELECT * FROM users WHERE username=?",
            (clean_username,),
        ).fetchone()

        if not user:
            return None, "invalid", {"attempts": 0, "max_attempts": max_attempts}

        locked, remaining = is_lockout_active(user["password_locked_until"], now=now)
        if locked:
            return None, "locked", {
                "user_id": user["id"],
                "role": user["role"],
                "remaining_seconds": remaining,
                "attempts": int(user["password_failed_attempts"] or 0),
                "max_attempts": max_attempts,
            }

        if verify_password(password, user["password_hash"]):
            con.execute(
                """UPDATE users
                   SET password_failed_attempts=0,
                       password_locked_until=NULL
                   WHERE id=?""",
                (user["id"],),
            )
            refreshed = con.execute(
                "SELECT * FROM users WHERE id=?",
                (user["id"],),
            ).fetchone()
            return _sanitize_user(refreshed), "ok", {
                "user_id": user["id"],
                "role": user["role"],
            }

        prev_attempts = (
            0
            if user["password_locked_until"]
            else int(user["password_failed_attempts"] or 0)
        )
        new_attempts = prev_attempts + 1
        locked_until = None
        if new_attempts >= max_attempts:
            locked_until = (now + timedelta(seconds=lockout_seconds)).isoformat()

        con.execute(
            """UPDATE users
               SET password_failed_attempts=?,
                   password_locked_until=?
               WHERE id=?""",
            (new_attempts, locked_until, user["id"]),
        )

        if locked_until:
            return None, "locked", {
                "user_id": user["id"],
                "role": user["role"],
                "remaining_seconds": lockout_seconds,
                "attempts": new_attempts,
                "max_attempts": max_attempts,
            }

        return None, "invalid", {
            "user_id": user["id"],
            "role": user["role"],
            "attempts": new_attempts,
            "max_attempts": max_attempts,
        }


def authenticate(username, password):
    user, status, _ = authenticate_with_status(username, password)
    return user if status == "ok" else None


def get_user_by_id(user_id):
    if not user_id:
        return None
    with _db_session(write=False) as con:
        row = con.execute(
            """SELECT id, full_name, username, role,
                      totp_enabled, totp_enrolled,
                      otp_failed_attempts, otp_locked_until,
                      password_failed_attempts, password_locked_until
               FROM users WHERE id=?""",
            (user_id,),
        ).fetchone()
        return _sanitize_user(row)


def get_all_users_security_overview():
    with _db_session(write=False) as con:
        rows = con.execute(
            """SELECT id, full_name, username, role,
                      totp_enabled, totp_enrolled,
                      otp_failed_attempts, otp_locked_until,
                      password_failed_attempts, password_locked_until
               FROM users ORDER BY role, id"""
        ).fetchall()
        return [_sanitize_user(row) for row in rows]


def get_user_totp_state(user_id):
    """Return internal TOTP state for verification only; never expose to UI/logs."""
    if not user_id:
        return None
    with _db_session(write=False) as con:
        row = con.execute(
            """SELECT id, role, totp_secret_enc, totp_enabled, totp_enrolled,
                      otp_failed_attempts, otp_locked_until, last_totp_timestep
               FROM users WHERE id=?""",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def save_user_totp_enrollment(user_id, encrypted_secret):
    if not user_id or not encrypted_secret:
        return False
    with _db_session(write=True) as con:
        cur = con.execute(
            """UPDATE users
               SET totp_secret_enc=?,
                   totp_enabled=1,
                   totp_enrolled=1,
                   otp_failed_attempts=0,
                   otp_locked_until=NULL
               WHERE id=?""",
            (encrypted_secret, user_id),
        )
        return cur.rowcount > 0


def disable_user_totp(user_id):
    with _db_session(write=True) as con:
        row = con.execute(
            "SELECT role FROM users WHERE id=?",
            (user_id,),
        ).fetchone()
        if not row:
            return False, "User not found."
        if is_2fa_mandatory(row["role"]):
            return False, "Two-factor authentication is mandatory for this role and cannot be disabled."

        con.execute(
            """UPDATE users
               SET totp_secret_enc=NULL,
                   totp_enabled=0,
                   totp_enrolled=0,
                   otp_failed_attempts=0,
                   otp_locked_until=NULL,
                   last_totp_timestep=NULL
               WHERE id=?""",
            (user_id,),
        )
        return True, "Two-factor authentication disabled."


def record_otp_failure(user_id, max_attempts=5, lockout_seconds=180):
    now = datetime.now()
    with _db_session(write=True) as con:
        row = con.execute(
            "SELECT otp_failed_attempts, otp_locked_until FROM users WHERE id=?",
            (user_id,),
        ).fetchone()
        if not row:
            return 0, None

        locked, _ = is_lockout_active(row["otp_locked_until"], now=now)
        if locked:
            return int(row["otp_failed_attempts"] or 0), row["otp_locked_until"]

        # If a prior lockout expired, start a fresh attempt window from 1.
        prev_attempts = 0 if row["otp_locked_until"] else int(row["otp_failed_attempts"] or 0)
        new_attempts = prev_attempts + 1
        locked_until = None
        if new_attempts >= max_attempts:
            locked_until = (now + timedelta(seconds=lockout_seconds)).isoformat()

        con.execute(
            """UPDATE users
               SET otp_failed_attempts=?, otp_locked_until=?
               WHERE id=?""",
            (new_attempts, locked_until, user_id),
        )
        return new_attempts, locked_until


def reset_otp_failures(user_id, used_timestep=None):
    with _db_session(write=True) as con:
        if used_timestep is not None:
            con.execute(
                """UPDATE users
                   SET otp_failed_attempts=0,
                       otp_locked_until=NULL,
                       last_totp_timestep=?
                   WHERE id=?""",
                (int(used_timestep), user_id),
            )
        else:
            con.execute(
                """UPDATE users
                   SET otp_failed_attempts=0,
                       otp_locked_until=NULL
                   WHERE id=?""",
                (user_id,),
            )


def _hash_session_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_auth_session(user_id, otp_verified=False, ttl_hours=8):
    token = secrets.token_urlsafe(32)
    token_hash = _hash_session_token(token)
    now = datetime.now()
    expires_at = (now + timedelta(hours=ttl_hours)).isoformat()

    with _db_session(write=True) as con:
        con.execute(
            """INSERT INTO auth_sessions
               (token_hash, user_id, password_verified, otp_verified, created_at, expires_at, revoked)
               VALUES (?, ?, 1, ?, ?, ?, 0)""",
            (token_hash, user_id, 1 if otp_verified else 0, now.isoformat(), expires_at),
        )
    return token


def get_auth_session(token):
    if not token or not isinstance(token, str):
        return None
    token_hash = _hash_session_token(token)
    with _db_session(write=False) as con:
        row = con.execute(
            "SELECT * FROM auth_sessions WHERE token_hash=? AND revoked=0",
            (token_hash,),
        ).fetchone()
    if not row:
        return None
    try:
        expires_at = datetime.fromisoformat(row["expires_at"])
    except ValueError:
        return None
    if expires_at <= datetime.now():
        revoke_auth_session(token)
        return None
    return dict(row)


def mark_auth_session_otp_verified(token):
    if not token or not isinstance(token, str):
        return False
    token_hash = _hash_session_token(token)
    with _db_session(write=True) as con:
        cur = con.execute(
            """UPDATE auth_sessions
               SET otp_verified=1
               WHERE token_hash=? AND revoked=0""",
            (token_hash,),
        )
        return cur.rowcount > 0


def revoke_auth_session(token):
    if not token or not isinstance(token, str):
        return
    token_hash = _hash_session_token(token)
    with _db_session(write=True) as con:
        con.execute(
            "UPDATE auth_sessions SET revoked=1 WHERE token_hash=?",
            (token_hash,),
        )


def get_all_patients():
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT id, full_name FROM users WHERE role='patient'"
        ).fetchall()

        return [dict(row) for row in rows]


def add_record(record_id, patient_id, filename, filepath, file_hash, cid):
    with _db_session(write=True) as con:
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
    with _db_session(write=False) as con:
        row = con.execute(
            "SELECT * FROM records WHERE id=?",
            (record_id,),
        ).fetchone()

        return dict(row) if row else None


def get_patient_records(patient_id):
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT * FROM records WHERE patient_id=?",
            (patient_id,),
        ).fetchall()

        return [dict(row) for row in rows]


def get_all_records():
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT * FROM records"
        ).fetchall()

        return [dict(row) for row in rows]


def request_access(record_id, patient_id, doctor_id):
    with _db_session(write=True) as con:
        record = con.execute(
            "SELECT patient_id FROM records WHERE id=?",
            (record_id,),
        ).fetchone()

        if not record:
            return False, "Record not found"

        owner_patient_id = record["patient_id"]
        now = datetime.now().isoformat()

        existing = con.execute(
            """SELECT id, status FROM permissions
            WHERE record_id=? AND doctor_id=?""",
            (record_id, doctor_id),
        ).fetchone()

        if existing:
            current_status = (existing["status"] or "").strip().lower()
            if current_status in ("denied", "revoked"):
                con.execute(
                    """UPDATE permissions
                    SET patient_id=?, status='pending', created_at=?
                    WHERE id=?""",
                    (owner_patient_id, now, existing["id"]),
                )
                return True, "Request resubmitted"
            if current_status == "approved":
                return False, "Access already approved"
            if current_status == "pending":
                return False, "Request already pending"
            return False, f"Request already exists (status: {existing['status']})"

        try:
            con.execute(
                """INSERT INTO permissions
                (record_id, patient_id, doctor_id, status, created_at)
                VALUES (?, ?, ?, 'pending', ?)""",
                (record_id, owner_patient_id, doctor_id, now),
            )
            return True, "Request submitted"
        except sqlite3.IntegrityError:
            row = con.execute(
                """SELECT id, status FROM permissions
                WHERE record_id=? AND doctor_id=?""",
                (record_id, doctor_id),
            ).fetchone()
            if not row:
                raise
            if (row["status"] or "").strip().lower() in ("denied", "revoked"):
                con.execute(
                    """UPDATE permissions
                    SET patient_id=?, status='pending', created_at=?
                    WHERE id=?""",
                    (owner_patient_id, now, row["id"]),
                )
                return True, "Request resubmitted"
            return False, "Request already exists"


def get_permissions(patient_id=None, doctor_id=None, status=None):
    query = """
        SELECT
            p.*,
            r.patient_id AS owner_patient_id,
            r.filename,
            r.cid,
            r.file_hash,
            r.created_at AS record_created_at,
            u.username AS doctor_username,
            u.full_name AS doctor_name
        FROM permissions p
        JOIN records r ON p.record_id=r.id
        LEFT JOIN users u ON p.doctor_id=u.id
        WHERE 1=1
    """
    params = []

    if patient_id is not None:
        query += " AND r.patient_id=?"
        params.append(patient_id)

    if doctor_id is not None:
        query += " AND p.doctor_id=?"
        params.append(doctor_id)

    if status is not None:
        query += " AND LOWER(p.status)=?"
        params.append(str(status).strip().lower())

    query += " ORDER BY p.created_at DESC, p.id DESC"

    with _db_session(write=False) as con:
        rows = con.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_pending_requests(patient_id):
    if not patient_id:
        return []
    return get_permissions(patient_id=patient_id, status="pending")


def get_active_permissions(patient_id):
    if not patient_id:
        return []
    return get_permissions(patient_id=patient_id, status="approved")


def update_permission(permission_id, status, patient_id=None):
    if not isinstance(status, str):
        return False

    normalized_status = status.strip().lower()
    if normalized_status not in ("approved", "denied", "revoked"):
        return False

    with _db_session(write=True) as con:
        if patient_id is not None:
            if not patient_id:
                return False
            row = con.execute(
                """SELECT p.id, r.patient_id AS owner_patient_id
                FROM permissions p
                JOIN records r ON p.record_id=r.id
                WHERE p.id=? AND r.patient_id=?""",
                (permission_id, patient_id),
            ).fetchone()
            if not row:
                return False
            con.execute(
                "UPDATE permissions SET status=?, patient_id=? WHERE id=?",
                (normalized_status, row["owner_patient_id"], permission_id),
            )
            return True

        cursor = con.execute(
            "UPDATE permissions SET status=? WHERE id=?",
            (normalized_status, permission_id),
        )
        return cursor.rowcount > 0


def has_access(record_id, doctor_id):
    with _db_session(write=False) as con:
        row = con.execute(
            """SELECT id FROM permissions
            WHERE record_id=? AND doctor_id=?
            AND status='approved'""",
            (record_id, doctor_id),
        ).fetchone()

        return row is not None


def add_audit(actor, event, details=""):
    with _db_session(write=True) as con:
        con.execute(
            """INSERT INTO audit_logs
            (actor, event, details, timestamp)
            VALUES (?, ?, ?, ?)""",
            (actor, event, details, datetime.now().isoformat()),
        )


def get_audit_logs():
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC"
        ).fetchall()

        return [dict(row) for row in rows]


def add_ledger_entry(event, data):
    with _db_session(write=True) as con:
        previous = con.execute(
            "SELECT entry_hash FROM ledger ORDER BY id DESC LIMIT 1"
        ).fetchone()

        previous_hash = previous["entry_hash"] if previous else "GENESIS"
        timestamp = datetime.now().isoformat()

        payload = json.dumps(
            [event, data, timestamp, previous_hash],
            sort_keys=True,
        )

        entry_hash = hashlib.sha256(
            payload.encode()
        ).hexdigest()

        con.execute(
            """INSERT INTO ledger
            (event, data, timestamp, previous_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?)""",
            (event, data, timestamp, previous_hash, entry_hash),
        )


def get_ledger():
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT * FROM ledger ORDER BY id DESC"
        ).fetchall()

        return [dict(row) for row in rows]


def verify_ledger():
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT * FROM ledger ORDER BY id"
        ).fetchall()

    previous_hash = "GENESIS"

    for row in rows:
        if row["previous_hash"] != previous_hash:
            return False

        payload = json.dumps(
            [
                row["event"],
                row["data"],
                row["timestamp"],
                row["previous_hash"],
            ],
            sort_keys=True,
        )

        expected = hashlib.sha256(
            payload.encode()
        ).hexdigest()

        if expected != row["entry_hash"]:
            return False

        previous_hash = row["entry_hash"]

    return True
