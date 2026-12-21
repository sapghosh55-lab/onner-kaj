
from modules import database as db


def log_event(actor, event, details=""):
    db.add_audit(actor, event, details)


def get_logs():
    return db.get_audit_logs()


def get_ledger():
    return db.get_ledger()


def verify_ledger():
    return db.verify_ledger()
