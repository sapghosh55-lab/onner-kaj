import hashlib
import json
import secrets
import socket
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from modules.authenticator import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    is_2fa_mandatory,
    is_lockout_active,
)
from modules.security import is_browser_on_host_computer
from modules.zkp import (
    create_schnorr_proof,
    generate_zkp_keypair,
    verify_schnorr_proof,
)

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
        ("zkp_public_key", "TEXT DEFAULT NULL"),
        ("zkp_witness_enc", "TEXT DEFAULT NULL"),
        ("notification_email", "TEXT DEFAULT NULL"),
        ("notification_phone", "TEXT DEFAULT NULL"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            con.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")


def _migrate_records_table(con):
    """Safely add metadata columns to existing records table."""
    existing_cols = {
        row["name"]
        for row in con.execute("PRAGMA table_info(records)").fetchall()
    }
    migrations = [
        ("record_type", "TEXT DEFAULT 'General'"),
        ("encrypted_hash", "TEXT DEFAULT NULL"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            con.execute(f"ALTER TABLE records ADD COLUMN {col_name} {col_def}")


def _migrate_alerts_table(con):
    """Safely add deduplication key column to existing alerts table."""
    existing_cols = {
        row["name"]
        for row in con.execute("PRAGMA table_info(alerts)").fetchall()
    }
    if "dedup_key" not in existing_cols:
        con.execute("ALTER TABLE alerts ADD COLUMN dedup_key TEXT DEFAULT NULL")
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts (dedup_key, acknowledged)"
    )


def _migrate_permissions_table(con):
    """Safely add access-expiration columns to existing permissions table."""
    existing_cols = {
        row["name"]
        for row in con.execute("PRAGMA table_info(permissions)").fetchall()
    }
    migrations = [
        ("expires_at", "TEXT DEFAULT NULL"),
        ("duration_hours", "REAL DEFAULT NULL"),
        ("updated_at", "TEXT DEFAULT NULL"),
    ]
    for col_name, col_def in migrations:
        if col_name not in existing_cols:
            con.execute(f"ALTER TABLE permissions ADD COLUMN {col_name} {col_def}")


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
        "has_zkp": bool(row["zkp_public_key"]) if "zkp_public_key" in keys else False,
        "notification_email": row["notification_email"] if "notification_email" in keys else None,
        "notification_phone": row["notification_phone"] if "notification_phone" in keys else None,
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

        CREATE TABLE IF NOT EXISTS emergency_access (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT NOT NULL,
            patient_id TEXT NOT NULL,
            doctor_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT DEFAULT NULL,
            revoked_by TEXT DEFAULT NULL
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            target_role TEXT NOT NULL,
            target_user_id TEXT DEFAULT NULL,
            record_id TEXT DEFAULT NULL,
            actor_id TEXT DEFAULT NULL,
            message TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            acknowledged_by TEXT DEFAULT NULL,
            acknowledged_at TEXT DEFAULT NULL,
            created_at TEXT NOT NULL,
            dedup_key TEXT DEFAULT NULL
        );

        CREATE TABLE IF NOT EXISTS system_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """)

        _migrate_users_table(con)
        _migrate_records_table(con)
        _migrate_permissions_table(con)
        _migrate_alerts_table(con)

        existing_db_id = con.execute(
            "SELECT value FROM system_state WHERE key='db_instance_id'"
        ).fetchone()
        if not existing_db_id:
            con.execute(
                """INSERT INTO system_state (key, value, updated_at)
                   VALUES ('db_instance_id', ?, ?)""",
                (secrets.token_hex(4).upper(), datetime.now().isoformat()),
            )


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


def grant_emergency_access(record_id, doctor_id, reason, duration_hours=1):
    """Grant a strictly time-bounded break-glass emergency override for a doctor."""
    clean_reason = (reason or "").strip()
    if len(clean_reason) < 10:
        return False, "Emergency justification must be at least 10 characters."
    if isinstance(duration_hours, bool) or not isinstance(duration_hours, (int, float)) or float(duration_hours) <= 0:
        return False, "Invalid emergency duration."

    now_dt = datetime.now()
    expires_dt = now_dt + timedelta(hours=float(duration_hours))

    with _db_session(write=True) as con:
        doc = con.execute(
            "SELECT id, role FROM users WHERE id=?",
            (doctor_id,),
        ).fetchone()
        if not doc or (doc["role"] or "").strip().lower() != "doctor":
            return False, "Only authenticated doctors may request emergency access."

        rec = con.execute(
            "SELECT id, patient_id FROM records WHERE id=?",
            (record_id,),
        ).fetchone()
        if not rec:
            return False, "Record not found."

        cur = con.execute(
            """INSERT INTO emergency_access
               (record_id, patient_id, doctor_id, reason, status, created_at, expires_at)
               VALUES (?, ?, ?, ?, 'active', ?, ?)""",
            (
                record_id,
                rec["patient_id"],
                doctor_id,
                clean_reason,
                now_dt.isoformat(),
                expires_dt.isoformat(),
            ),
        )
        return True, cur.lastrowid


def get_active_emergency_access(record_id, doctor_id):
    with _db_session(write=False) as con:
        rows = con.execute(
            """SELECT e.*, r.filename, u.full_name AS doctor_name
               FROM emergency_access e
               JOIN records r ON e.record_id = r.id
               LEFT JOIN users u ON e.doctor_id = u.id
               WHERE e.record_id=? AND e.doctor_id=? AND e.status='active'
               ORDER BY e.id DESC""",
            (record_id, doctor_id),
        ).fetchall()

    now_dt = datetime.now()
    for row in rows:
        item = dict(row)
        if not is_permission_expired(row, now=now_dt):
            return item
    return None


def get_all_emergency_accesses(patient_id=None, doctor_id=None):
    query = """
        SELECT e.*, r.filename, u.full_name AS doctor_name
        FROM emergency_access e
        JOIN records r ON e.record_id = r.id
        LEFT JOIN users u ON e.doctor_id = u.id
        WHERE 1=1
    """
    params = []
    if patient_id is not None:
        query += " AND r.patient_id=?"
        params.append(patient_id)
    if doctor_id is not None:
        query += " AND e.doctor_id=?"
        params.append(doctor_id)
    query += " ORDER BY e.id DESC"

    with _db_session(write=False) as con:
        rows = con.execute(query, params).fetchall()

    now_dt = datetime.now()
    result = []
    for row in rows:
        item = dict(row)
        expired = item.get("status") == "active" and is_permission_expired(row, now=now_dt)
        item["is_expired"] = expired
        item["effective_status"] = "expired" if expired else item.get("status")
        result.append(item)
    return result


def revoke_emergency_access(emergency_id, actor_id, actor_role):
    clean_role = (actor_role or "").strip().lower()
    if clean_role not in ("patient", "admin"):
        return False
    now_iso = datetime.now().isoformat()
    with _db_session(write=True) as con:
        if clean_role == "patient":
            cur = con.execute(
                """UPDATE emergency_access
                   SET status='revoked', revoked_at=?, revoked_by=?
                   WHERE id=? AND patient_id=? AND status='active'""",
                (now_iso, actor_id, emergency_id, actor_id),
            )
        else:
            cur = con.execute(
                """UPDATE emergency_access
                   SET status='revoked', revoked_at=?, revoked_by=?
                   WHERE id=? AND status='active'""",
                (now_iso, actor_id, emergency_id),
            )
        return cur.rowcount > 0


def set_system_state(key, value):
    """Persist a lightweight system key-value state entry in SQLite."""
    now_iso = datetime.now().isoformat()
    with _db_session(write=True) as con:
        con.execute(
            """INSERT INTO system_state (key, value, updated_at)
               VALUES (?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
            (str(key), str(value), now_iso),
        )


def get_system_state(key, default=None):
    with _db_session(write=False) as con:
        row = con.execute(
            "SELECT value FROM system_state WHERE key=?",
            (str(key),),
        ).fetchone()
        return row["value"] if row else default


def get_database_identity():
    """Return Host machine name, persistent short DB ID, total account count, and Host presence."""
    db_id = get_system_state("db_instance_id")
    if not db_id:
        db_id = secrets.token_hex(4).upper()
        set_system_state("db_instance_id", db_id)

    with _db_session(write=False) as con:
        account_count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        has_host = (
            con.execute(
                "SELECT 1 FROM users WHERE LOWER(role)='admin' LIMIT 1"
            ).fetchone()
            is not None
        )

    return {
        "host_name": socket.gethostname(),
        "db_id": db_id,
        "account_count": int(account_count),
        "has_host": has_host,
    }


def get_all_users_map():
    """Return non-sensitive user metadata indexed by user ID."""
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT id, full_name, username, role FROM users"
        ).fetchall()
        return {row["id"]: dict(row) for row in rows}


def get_doctors_with_record_access(record_id):
    """Return distinct doctor IDs that currently hold active consent or emergency access."""
    now_dt = datetime.now()
    doctor_ids = set()
    with _db_session(write=False) as con:
        perm_rows = con.execute(
            "SELECT doctor_id, status, expires_at FROM permissions WHERE record_id=? AND LOWER(status)='approved'",
            (record_id,),
        ).fetchall()
        for row in perm_rows:
            if not is_permission_expired(row, now=now_dt):
                doctor_ids.add(row["doctor_id"])

        emg_rows = con.execute(
            "SELECT doctor_id, status, expires_at FROM emergency_access WHERE record_id=? AND LOWER(status)='active'",
            (record_id,),
        ).fetchall()
        for row in emg_rows:
            exp = row["expires_at"]
            try:
                if exp and now_dt <= datetime.fromisoformat(str(exp)):
                    doctor_ids.add(row["doctor_id"])
            except ValueError:
                pass
    return sorted(doctor_ids)


def update_user_notification_contacts(user_id, email=None, phone=None):
    """Store optional email/phone contacts for outside-app security/emergency alerts."""
    clean_email = (email or "").strip() or None
    clean_phone = (phone or "").strip() or None

    if clean_email and ("@" not in clean_email or "." not in clean_email.split("@")[-1]):
        return False, "Please enter a valid email address or leave blank."
    if clean_phone and len("".join(ch for ch in clean_phone if ch.isdigit())) < 7:
        return False, "Please enter a valid phone number (with country code) or leave blank."

    with _db_session(write=True) as con:
        cur = con.execute(
            "UPDATE users SET notification_email=?, notification_phone=? WHERE id=?",
            (clean_email, clean_phone, user_id),
        )
        if cur.rowcount == 0:
            return False, "User account not found."
        return True, "External notification preferences updated."


def _resolve_alert_contact_targets(con, target_roles, target_user_id=None, target_doctor_ids=None):
    emails = []
    phones = []
    for role in target_roles:
        clean_role = (role or "").strip().lower()
        if not clean_role:
            continue
        if clean_role == "doctor" and target_doctor_ids:
            placeholders = ",".join("?" for _ in target_doctor_ids)
            rows = con.execute(
                f"SELECT notification_email, notification_phone FROM users WHERE LOWER(role)='doctor' AND id IN ({placeholders})",
                list(target_doctor_ids),
            ).fetchall()
        elif clean_role in ("patient", "doctor") and target_user_id:
            rows = con.execute(
                "SELECT notification_email, notification_phone FROM users WHERE LOWER(role)=? AND id=?",
                (clean_role, target_user_id),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT notification_email, notification_phone FROM users WHERE LOWER(role)=?",
                (clean_role,),
            ).fetchall()
        for r in rows:
            if r["notification_email"]:
                emails.append(r["notification_email"])
            if r["notification_phone"]:
                phones.append(r["notification_phone"])
    return list(dict.fromkeys(emails)), list(dict.fromkeys(phones))


def broadcast_alert(
    severity,
    category,
    target_roles,
    message,
    target_user_id=None,
    record_id=None,
    actor_id=None,
    dedup_key=None,
    target_doctor_ids=None,
):
    """Create persistent security/clinical alerts with optional deduplication.

    When ``dedup_key`` is supplied, an existing unacknowledged alert with the
    same key and target scope prevents duplicate alert insertion. Also triggers
    optional outside-app Email/SMS alerts when configured in `.env`.
    """
    clean_sev = (severity or "MEDIUM").strip().upper()
    clean_cat = (category or "SYSTEM").strip().upper()
    now_iso = datetime.now().isoformat()
    created_ids = []
    email_targets = []
    sms_targets = []

    with _db_session(write=True) as con:
        for role in target_roles:
            clean_role = (role or "").strip().lower()
            if not clean_role:
                continue

            if clean_role == "doctor" and target_doctor_ids:
                scoped_targets = list(dict.fromkeys(str(d) for d in target_doctor_ids if d))
            elif clean_role in ("patient", "doctor"):
                scoped_targets = [target_user_id]
            else:
                scoped_targets = [None]

            for scoped_user in scoped_targets:
                if dedup_key:
                    existing = con.execute(
                        """SELECT id FROM alerts
                           WHERE dedup_key=? AND target_role=?
                             AND COALESCE(target_user_id, '')=COALESCE(?, '')
                             AND acknowledged=0
                           LIMIT 1""",
                        (dedup_key, clean_role, scoped_user),
                    ).fetchone()
                    if existing:
                        continue

                cur = con.execute(
                    """INSERT INTO alerts
                       (severity, category, target_role, target_user_id, record_id, actor_id, message, created_at, dedup_key)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        clean_sev,
                        clean_cat,
                        clean_role,
                        scoped_user,
                        record_id,
                        actor_id,
                        message,
                        now_iso,
                        dedup_key,
                    ),
                )
                created_ids.append(cur.lastrowid)

        if created_ids:
            email_targets, sms_targets = _resolve_alert_contact_targets(
                con,
                target_roles,
                target_user_id=target_user_id,
                target_doctor_ids=target_doctor_ids,
            )

    if created_ids:
        try:
            from modules.notifications import dispatch_external_alerts

            dispatch_external_alerts(
                severity=clean_sev,
                category=clean_cat,
                message=message,
                email_recipients=email_targets,
                sms_recipients=sms_targets,
            )
        except Exception:
            pass
    return created_ids


def get_alerts_for_role(role, user_id=None, include_acknowledged=False):
    clean_role = (role or "").strip().lower()
    if not clean_role:
        return []
    query = "SELECT * FROM alerts WHERE target_role=?"
    params = [clean_role]
    if clean_role in ("patient", "doctor") and user_id is not None:
        query += " AND (target_user_id=? OR target_user_id IS NULL)"
        params.append(user_id)
    if not include_acknowledged:
        query += " AND acknowledged=0"
    query += " ORDER BY id DESC"

    with _db_session(write=False) as con:
        rows = con.execute(query, params).fetchall()
        return [dict(row) for row in rows]


def get_tamper_alerts(limit=200):
    """Return tamper alert events joined with record owner details for Auditor/Host review."""
    with _db_session(write=False) as con:
        rows = con.execute(
            """SELECT a.id, a.record_id, a.severity, a.message, a.acknowledged,
                      a.acknowledged_by, a.acknowledged_at, a.created_at, a.target_role,
                      r.filename AS filename, r.patient_id AS patient_id,
                      u.full_name AS patient_name
               FROM alerts a
               LEFT JOIN records r ON a.record_id = r.id
               LEFT JOIN users u ON r.patient_id = u.id
               WHERE a.category='TAMPER_DETECTED' AND a.target_role='auditor'
               ORDER BY a.id DESC
               LIMIT ?""",
            (int(limit),),
        ).fetchall()
        return [dict(row) for row in rows]


def acknowledge_alert(alert_id, user_id, role):
    clean_role = (role or "").strip().lower()
    now_iso = datetime.now().isoformat()
    with _db_session(write=True) as con:
        if clean_role in ("patient", "doctor"):
            cur = con.execute(
                """UPDATE alerts
                   SET acknowledged=1, acknowledged_by=?, acknowledged_at=?
                   WHERE id=? AND target_role=? AND (target_user_id=? OR target_user_id IS NULL)""",
                (user_id, now_iso, alert_id, clean_role, user_id),
            )
        else:
            cur = con.execute(
                """UPDATE alerts
                   SET acknowledged=1, acknowledged_by=?, acknowledged_at=?
                   WHERE id=? AND target_role=?""",
                (user_id, now_iso, alert_id, clean_role),
            )
        return cur.rowcount > 0


def get_user_trust_telemetry(user_id):
    """Aggregate real permission, authentication, and audit telemetry for a user."""
    with _db_session(write=False) as con:
        user_row = con.execute(
            """SELECT id, role, totp_enabled, totp_enrolled,
                      password_failed_attempts, otp_failed_attempts, zkp_public_key
               FROM users WHERE id=?""",
            (user_id,),
        ).fetchone()
        if not user_row:
            return None

        perm_rows = con.execute(
            "SELECT status, expires_at FROM permissions WHERE doctor_id=? OR patient_id=?",
            (user_id, user_id),
        ).fetchall()
        emg_count = con.execute(
            "SELECT COUNT(*) FROM emergency_access WHERE doctor_id=? OR patient_id=?",
            (user_id, user_id),
        ).fetchone()[0]
        retrieved_count = con.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE actor=? AND event IN ('RECORD_RETRIEVED', 'EMERGENCY_RECORD_RETRIEVED')",
            (user_id,),
        ).fetchone()[0]
        denied_audit_count = con.execute(
            """SELECT COUNT(*) FROM audit_logs
               WHERE actor=? AND UPPER(event) IN (
                   'ACCESS_DENIED', 'UNAUTHORIZED_ACCESS_ATTEMPT',
                   'LOGIN_FAILED', 'LOGIN_LOCKED',
                   'PASSWORD_LOGIN_FAILED', 'PASSWORD_LOCKED',
                   'OTP_VERIFICATION_FAILED', 'OTP_LOCKED',
                   'WRONG_ROLE_LOGIN_ATTEMPT'
               )""",
            (user_id,),
        ).fetchone()[0]

    now_dt = datetime.now()
    approved = 0
    denied = 0
    revoked = 0
    expired = 0
    for row in perm_rows:
        st_val = (row["status"] or "").strip().lower()
        if st_val == "approved":
            if is_permission_expired(row, now=now_dt):
                expired += 1
            else:
                approved += 1
        elif st_val == "denied":
            denied += 1
        elif st_val == "revoked":
            revoked += 1

    return {
        "user_id": user_row["id"],
        "role": user_row["role"],
        "totp_enabled": bool(user_row["totp_enabled"]),
        "totp_enrolled": bool(user_row["totp_enrolled"]),
        "has_zkp": bool(user_row["zkp_public_key"]),
        "password_failed_attempts": int(user_row["password_failed_attempts"] or 0),
        "otp_failed_attempts": int(user_row["otp_failed_attempts"] or 0),
        "approved_permissions": approved,
        "denied_permissions": denied,
        "revoked_permissions": revoked,
        "expired_permissions": expired,
        "emergency_accesses": int(emg_count),
        "record_retrievals": int(retrieved_count),
        "denied_audit_events": int(denied_audit_count),
    }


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
            "SELECT id FROM users WHERE LOWER(TRIM(username))=LOWER(?)",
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
            "SELECT id FROM users WHERE LOWER(TRIM(username))=LOWER(?)",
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


def register_public_user(name, username, password, role="patient"):
    """Public self-registration endpoint; strictly limited to Patient accounts."""
    clean_role = (role or "").strip().lower()
    if clean_role != "patient":
        return False, "Public registration is allowed for Patient accounts only. Doctor and Auditor accounts must be created by a logged-in Host."
    return register_patient(name, username, password)


def _verify_logged_in_host(auth_token):
    """Verify auth_token belongs to an active, 2FA-verified Host (admin) session."""
    session = get_auth_session(auth_token)
    if not session or not session.get("password_verified"):
        return None, "Unauthorized: Host login session required."

    actor = get_user_by_id(session["user_id"])
    if not actor or (actor.get("role") or "").strip().lower() != "admin":
        return None, "Unauthorized: Only a logged-in Host can perform this action."

    mandatory = is_2fa_mandatory(actor["role"])
    has_2fa = bool(actor.get("totp_enabled")) and bool(actor.get("totp_enrolled"))
    if (mandatory or has_2fa) and not session.get("otp_verified"):
        return None, "Unauthorized: Host 2FA verification is required."

    return actor, None


def create_staff_account_as_host(auth_token, full_name, username, password, role):
    """Server-side gated staff creation requiring an authenticated, 2FA-verified Host session."""
    _, err = _verify_logged_in_host(auth_token)
    if err:
        return False, err

    clean_role = (role or "").strip().lower()
    if clean_role not in ("admin", "doctor", "auditor"):
        return False, "Host dashboard can only create Host, Doctor, or Auditor accounts."

    return create_staff_user(full_name, username, password, clean_role)


def reset_staff_password_as_host(auth_token, target_user_id, new_password, confirm_password):
    """Server-side gated staff password reset requiring an authenticated, 2FA-verified Host."""
    actor, err = _verify_logged_in_host(auth_token)
    if err:
        return False, err

    clean_target_id = (target_user_id or "").strip()
    if not clean_target_id:
        return False, "Target account ID is required."
    if not new_password or len(new_password) < 8:
        return False, "New password must contain at least 8 characters."
    if new_password != confirm_password:
        return False, "Passwords do not match."

    with _db_session(write=True) as con:
        target = con.execute(
            "SELECT id, full_name, username, role FROM users WHERE id=?",
            (clean_target_id,),
        ).fetchone()
        if not target:
            return False, "Staff account not found."
        if (target["role"] or "").strip().lower() not in STAFF_ROLE_PREFIXES:
            return False, "Only staff accounts (Host, Doctor, Auditor) can be reset here."

        con.execute(
            """UPDATE users
               SET password_hash=?,
                   password_failed_attempts=0,
                   password_locked_until=NULL
               WHERE id=?""",
            (hash_password(new_password), clean_target_id),
        )
        if clean_target_id != actor["id"]:
            con.execute(
                "UPDATE auth_sessions SET revoked=1 WHERE user_id=?",
                (clean_target_id,),
            )

        return True, {
            "id": target["id"],
            "full_name": target["full_name"],
            "username": target["username"],
            "role": target["role"],
        }


def unlock_account_as_host(auth_token, target_user_id):
    """Server-side gated login lock clearing requiring an authenticated, 2FA-verified Host."""
    _, err = _verify_logged_in_host(auth_token)
    if err:
        return False, err

    clean_target_id = (target_user_id or "").strip()
    if not clean_target_id:
        return False, "Target account ID is required."

    with _db_session(write=True) as con:
        target = con.execute(
            "SELECT id, full_name, username, role FROM users WHERE id=?",
            (clean_target_id,),
        ).fetchone()
        if not target:
            return False, "Account not found."

        con.execute(
            """UPDATE users
               SET password_failed_attempts=0,
                   password_locked_until=NULL,
                   otp_failed_attempts=0,
                   otp_locked_until=NULL
               WHERE id=?""",
            (clean_target_id,),
        )
        return True, {
            "id": target["id"],
            "full_name": target["full_name"],
            "username": target["username"],
            "role": target["role"],
        }


def find_case_conflict_usernames():
    """Return any groups of existing usernames that differ only by case or whitespace."""
    with _db_session(write=False) as con:
        rows = con.execute(
            "SELECT id, full_name, username, role FROM users ORDER BY id"
        ).fetchall()
    groups = {}
    for row in rows:
        key = str(row["username"] or "").strip().lower()
        groups.setdefault(key, []).append(dict(row))
    return {k: v for k, v in groups.items() if len(v) > 1}


def create_host_on_host_machine(full_name, username, password, confirm_password):
    """Create a Host (admin) account only when the server verifies the browser is on the Host computer."""
    is_host, reason, client_ip = is_browser_on_host_computer()
    if not is_host:
        return (
            False,
            f"Refused: Host accounts can only be created from a browser on the Host computer itself ({reason}).",
            {"status": "refused_remote", "client_ip": client_ip, "reason": reason},
        )

    clean_name = (full_name or "").strip()
    clean_username = (username or "").strip()
    if not clean_name or not clean_username:
        return False, "Full name and username are required.", {"status": "validation_error"}
    if not password or len(password) < 8:
        return False, "Password must contain at least 8 characters.", {"status": "validation_error"}
    if password != confirm_password:
        return False, "Passwords do not match.", {"status": "validation_error"}

    ok, result = create_staff_user(clean_name, clean_username, password, "admin")
    if not ok:
        return False, result, {"status": "error"}
    return True, result, {"status": "created", "client_ip": client_ip}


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
            "SELECT * FROM users WHERE TRIM(username)=?",
            (clean_username,),
        ).fetchone()
        if not user:
            user = con.execute(
                "SELECT * FROM users WHERE LOWER(TRIM(username))=LOWER(?) ORDER BY id LIMIT 1",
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
                      password_failed_attempts, password_locked_until,
                      zkp_public_key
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
                      password_failed_attempts, password_locked_until,
                      zkp_public_key
               FROM users ORDER BY role, id"""
        ).fetchall()
        return [_sanitize_user(row) for row in rows]


def ensure_user_zkp_keys(user_id):
    """Ensure user has a Schnorr ZKP public key & AES-GCM encrypted witness."""
    if not user_id:
        return None
    with _db_session(write=True) as con:
        row = con.execute(
            "SELECT zkp_public_key, zkp_witness_enc FROM users WHERE id=?",
            (user_id,),
        ).fetchone()
        if not row:
            return None
        if row["zkp_public_key"] and row["zkp_witness_enc"]:
            return row["zkp_public_key"]

        priv_hex, pub_hex = generate_zkp_keypair()
        enc_witness = encrypt_totp_secret(priv_hex)
        con.execute(
            "UPDATE users SET zkp_public_key=?, zkp_witness_enc=? WHERE id=?",
            (pub_hex, enc_witness, user_id),
        )
        return pub_hex


def verify_user_zkp_identity(user_id, context):
    """Generate and verify a Fiat-Shamir Schnorr NIZK proof for ``user_id``."""
    if not user_id or not context:
        return False, "Missing user ID or ZKP context", None

    ensure_user_zkp_keys(user_id)
    with _db_session(write=False) as con:
        row = con.execute(
            "SELECT zkp_public_key, zkp_witness_enc FROM users WHERE id=?",
            (user_id,),
        ).fetchone()
    if not row or not row["zkp_public_key"] or not row["zkp_witness_enc"]:
        return False, "ZKP identity keys not initialized", None

    try:
        priv_hex = decrypt_totp_secret(row["zkp_witness_enc"])
        proof = create_schnorr_proof(priv_hex, row["zkp_public_key"], context)
        ok, reason = verify_schnorr_proof(row["zkp_public_key"], proof, context)
        return ok, reason, proof
    except Exception as exc:
        return False, f"ZKP verification error: {exc}", None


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


def add_record(
    record_id,
    patient_id,
    filename,
    filepath,
    file_hash,
    cid,
    record_type="General",
    encrypted_hash=None,
):
    with _db_session(write=True) as con:
        con.execute(
            """INSERT INTO records
            (id, patient_id, filename, filepath, file_hash, cid, created_at, record_type, encrypted_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                record_id,
                patient_id,
                filename,
                filepath,
                file_hash,
                cid,
                datetime.now().isoformat(),
                record_type or "General",
                encrypted_hash,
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


def is_permission_expired(perm, now=None):
    """Return True if a permission has an expires_at timestamp in the past (or invalid)."""
    if not perm:
        return True
    expires_at = perm["expires_at"] if "expires_at" in perm.keys() else None
    if expires_at is None or not str(expires_at).strip():
        return False
    try:
        expiry = datetime.fromisoformat(str(expires_at).strip())
    except ValueError:
        return True
    current = datetime.now() if now is None else now
    return expiry <= current


def _enrich_permission_row(row):
    item = dict(row)
    raw_status = (item.get("status") or "").strip().lower()
    expired = raw_status == "approved" and is_permission_expired(item)
    item["is_expired"] = expired
    item["effective_status"] = "expired" if expired else raw_status
    return item


def request_access(record_id, patient_id, doctor_id):
    with _db_session(write=True) as con:
        record = con.execute(
            "SELECT patient_id FROM records WHERE id=?",
            (record_id,),
        ).fetchone()

        if not record:
            return False, "Record not found"

        owner_patient_id = record["patient_id"]
        now_dt = datetime.now()
        now = now_dt.isoformat()

        existing = con.execute(
            """SELECT id, status, expires_at FROM permissions
            WHERE record_id=? AND doctor_id=?""",
            (record_id, doctor_id),
        ).fetchone()

        if existing:
            current_status = (existing["status"] or "").strip().lower()
            expired_approved = current_status == "approved" and is_permission_expired(
                existing, now=now_dt
            )
            if current_status in ("denied", "revoked") or expired_approved:
                con.execute(
                    """UPDATE permissions
                    SET patient_id=?, status='pending', created_at=?,
                        expires_at=NULL, duration_hours=NULL, updated_at=?
                    WHERE id=?""",
                    (owner_patient_id, now, now, existing["id"]),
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
                """SELECT id, status, expires_at FROM permissions
                WHERE record_id=? AND doctor_id=?""",
                (record_id, doctor_id),
            ).fetchone()
            if not row:
                raise
            row_status = (row["status"] or "").strip().lower()
            if row_status in ("denied", "revoked") or (
                row_status == "approved" and is_permission_expired(row, now=now_dt)
            ):
                con.execute(
                    """UPDATE permissions
                    SET patient_id=?, status='pending', created_at=?,
                        expires_at=NULL, duration_hours=NULL, updated_at=?
                    WHERE id=?""",
                    (owner_patient_id, now, now, row["id"]),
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
        return [_enrich_permission_row(row) for row in rows]


def get_pending_requests(patient_id):
    if not patient_id:
        return []
    return get_permissions(patient_id=patient_id, status="pending")


def get_active_permissions(patient_id):
    if not patient_id:
        return []
    return [
        p
        for p in get_permissions(patient_id=patient_id, status="approved")
        if not p["is_expired"]
    ]


def get_doctor_active_permissions(doctor_id):
    if not doctor_id:
        return []
    return [
        p
        for p in get_permissions(doctor_id=doctor_id, status="approved")
        if not p["is_expired"]
    ]


def update_permission(permission_id, status, patient_id=None, duration_hours=None):
    if not isinstance(status, str):
        return False

    normalized_status = status.strip().lower()
    if normalized_status not in ("approved", "denied", "revoked"):
        return False

    now_dt = datetime.now()
    now_iso = now_dt.isoformat()
    expires_at = None
    stored_duration = None

    if normalized_status == "approved" and duration_hours is not None:
        if isinstance(duration_hours, bool) or not isinstance(duration_hours, (int, float)):
            return False
        if float(duration_hours) <= 0:
            return False
        stored_duration = float(duration_hours)
        expires_at = (now_dt + timedelta(hours=stored_duration)).isoformat()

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
                """UPDATE permissions
                   SET status=?, patient_id=?, expires_at=?, duration_hours=?, updated_at=?
                   WHERE id=?""",
                (
                    normalized_status,
                    row["owner_patient_id"],
                    expires_at,
                    stored_duration,
                    now_iso,
                    permission_id,
                ),
            )
            return True

        cursor = con.execute(
            """UPDATE permissions
               SET status=?, expires_at=?, duration_hours=?, updated_at=?
               WHERE id=?""",
            (normalized_status, expires_at, stored_duration, now_iso, permission_id),
        )
        return cursor.rowcount > 0


def has_access(record_id, doctor_id):
    with _db_session(write=False) as con:
        row = con.execute(
            """SELECT id, status, expires_at FROM permissions
            WHERE record_id=? AND doctor_id=?
            AND status='approved'""",
            (record_id, doctor_id),
        ).fetchone()

        if not row:
            return False
        return not is_permission_expired(row)


def unlock_user_account(user_id):
    if not user_id:
        return False
    with _db_session(write=True) as con:
        cur = con.execute(
            """UPDATE users
               SET password_failed_attempts=0,
                   password_locked_until=NULL,
                   otp_failed_attempts=0,
                   otp_locked_until=NULL
               WHERE id=?""",
            (user_id,),
        )
        return cur.rowcount > 0


def get_patient_access_history(patient_id):
    """Return audit events involving records owned by ``patient_id``."""
    if not patient_id:
        return []

    with _db_session(write=False) as con:
        rec_rows = con.execute(
            "SELECT id, filename FROM records WHERE patient_id=?",
            (patient_id,),
        ).fetchall()
        if not rec_rows:
            return []

        records_by_id = {row["id"]: row["filename"] for row in rec_rows}
        audit_rows = con.execute(
            """SELECT a.id, a.actor, a.event, a.details, a.timestamp,
                      u.full_name AS actor_name, u.role AS actor_role
               FROM audit_logs a
               LEFT JOIN users u ON a.actor = u.id
               ORDER BY a.id DESC"""
        ).fetchall()

    history = []
    for row in audit_rows:
        details = row["details"] or ""
        matched_record_id = None
        for rid in records_by_id:
            if rid in details:
                matched_record_id = rid
                break
        if matched_record_id is None:
            continue

        history.append(
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "actor": row["actor"],
                "actor_name": row["actor_name"] or row["actor"],
                "actor_role": (row["actor_role"] or "system").upper(),
                "event": row["event"],
                "record_id": matched_record_id,
                "filename": records_by_id[matched_record_id],
                "details": details,
            }
        )
    return history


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
