
import json
import hashlib

from modules.database import (
    add_audit,
    get_audit_logs,
    add_ledger_entry,
    get_ledger,
    verify_ledger
)


def log_event(actor, event, details=""):
    add_audit(actor, event, details)

    add_ledger_entry(
        event,
        json.dumps({
            "actor": actor,
            "details": details
        }, sort_keys=True)
    )

    return True


def get_all_logs():
    return get_audit_logs()


def get_blockchain():
    return get_ledger()


def verify_blockchain():
    return verify_ledger()


def get_audit_summary():
    logs = get_all_logs()

    return {
        "total_events": len(logs),
        "ledger_valid": verify_blockchain(),
        "recent_events": logs[:5]
    }


def verify_file_integrity(record_id):
    from modules.storage import verify_record

    return verify_record(record_id)
