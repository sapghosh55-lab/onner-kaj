"""Audit logging and local hash-linked ledger inspection.

Note: The ledger managed through ``modules.database`` is a local hash-linked
ledger simulation (not a real decentralized blockchain).
"""

from modules import database as db


def log_event(actor, event, details=""):
    """Record an audit log entry via the database layer.

    Common event names include:
    - RECORD_UPLOADED
    - RECORD_RETRIEVED
    - INTEGRITY_CHECK_FAILED
    - TAMPER_TEST
    - PERMISSION_REQUESTED
    - PERMISSION_APPROVED
    - PERMISSION_DENIED
    - PERMISSION_REVOKED
    """
    actor_str = str(actor).strip()
    event_str = str(event).strip()
    details_str = "" if details is None else str(details)

    if not actor_str:
        raise ValueError("actor must be a non-empty string")
    if not event_str:
        raise ValueError("event must be a non-empty string")

    db.add_audit(actor_str, event_str, details_str)


def get_logs():
    """Return all audit log entries (most recent first)."""
    return db.get_audit_logs()


def get_ledger():
    """Return all local hash-linked ledger entries (most recent first)."""
    return db.get_ledger()


def verify_ledger():
    """Verify hash-chain integrity of the local ledger simulation."""
    return db.verify_ledger()
