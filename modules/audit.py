"""Audit logging and verification for the hash-linked SQLite ledger.

Note: Entries are stored as a SHA-256 hash-linked ledger in SQLite,
not a decentralized blockchain.
"""

import hashlib
import json
import os
import threading
from pathlib import Path

import requests
from dotenv import load_dotenv

from modules.database import (
    add_audit,
    add_ledger_entry,
    get_audit_logs as _db_get_audit_logs,
    get_ledger as _db_get_ledger,
    verify_ledger as _db_verify_ledger,
)

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env", override=False)

# Canonical workflow event names
EVENT_RECORD_UPLOADED = "record_uploaded"
EVENT_ACCESS_REQUEST = "access_request"
EVENT_ACCESS_APPROVED = "access_approved"
EVENT_ACCESS_DENIED = "access_denied"
EVENT_ACCESS_REVOKED = "access_revoked"
EVENT_RECORD_VIEWED = "record_viewed"
EVENT_UNAUTHORIZED_ACCESS_ATTEMPT = "unauthorized_access_attempt"

GENESIS_HASH = "GENESIS"
LEDGER_STORAGE_TYPE = "hash-linked SQLite ledger"
_AUDIT_LOCK = threading.RLock()


def get_blockchain_status() -> dict:
    """Return honest status of SQLite hash-chain vs Hyperledger Fabric Gateway."""
    gateway_url = os.environ.get("FABRIC_GATEWAY_URL", "").strip().rstrip("/")
    channel = os.environ.get("FABRIC_CHANNEL", "ehr-channel").strip() or "ehr-channel"
    chaincode = os.environ.get("FABRIC_CHAINCODE", "ehr_audit").strip() or "ehr_audit"

    if not gateway_url:
        return {
            "fabric_configured": False,
            "fabric_reachable": False,
            "backend": "Local SQLite Hash Chain (Hyperledger Fabric not configured)",
            "channel": channel,
            "chaincode": chaincode,
        }

    headers = {}
    token = os.environ.get("FABRIC_API_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    reachable = False
    try:
        resp = requests.get(f"{gateway_url}/health", headers=headers, timeout=3)
        reachable = resp.status_code == 200
    except Exception:
        reachable = False

    return {
        "fabric_configured": True,
        "fabric_reachable": reachable,
        "backend": (
            f"Hyperledger Fabric Gateway ({channel}/{chaincode})"
            if reachable
            else "Hyperledger Fabric Gateway (configured but unreachable; SQLite fallback active)"
        ),
        "channel": channel,
        "chaincode": chaincode,
    }


def _submit_to_fabric_gateway(ledger_payload: dict) -> str | None:
    gateway_url = os.environ.get("FABRIC_GATEWAY_URL", "").strip().rstrip("/")
    if not gateway_url:
        return None

    headers = {"Content-Type": "application/json"}
    token = os.environ.get("FABRIC_API_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    channel = os.environ.get("FABRIC_CHANNEL", "ehr-channel").strip() or "ehr-channel"
    chaincode = os.environ.get("FABRIC_CHAINCODE", "ehr_audit").strip() or "ehr_audit"
    body = {
        "channel": channel,
        "chaincode": chaincode,
        "function": "RecordAuditEvent",
        "payload": ledger_payload,
    }

    try:
        resp = requests.post(
            f"{gateway_url}/transactions",
            headers=headers,
            json=body,
            timeout=5,
        )
        if resp.status_code in (200, 201, 202):
            return resp.json().get("tx_id")
    except Exception:
        if os.environ.get("FABRIC_STRICT", "").strip().lower() == "true":
            raise
    if os.environ.get("FABRIC_STRICT", "").strip().lower() == "true":
        raise RuntimeError("Hyperledger Fabric gateway rejected or failed transaction submission.")
    return None


def _row_to_dict(row):
    if isinstance(row, dict):
        return dict(row)
    if hasattr(row, "keys"):
        return {key: row[key] for key in row.keys()}
    return {"value": row}


def _canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def _sha256_json(data):
    return hashlib.sha256(_canonical_json(data).encode("utf-8")).hexdigest()


def _format_details(details, fields=None):
    parts = []
    if fields:
        for key, value in fields.items():
            if value not in (None, ""):
                parts.append(f"{key}={value}")
    if details not in (None, ""):
        text = details if isinstance(details, str) else _canonical_json(details)
        parts.append(text)
    return " | ".join(parts)


def _get_latest_entry_hash():
    entries = get_ledger()
    if not entries:
        return GENESIS_HASH
    latest = max(
        entries,
        key=lambda entry: entry.get("id") if isinstance(entry.get("id"), int) else -1,
    )
    return latest.get("entry_hash") or GENESIS_HASH


def log_event(actor, event, details="", metadata=None):
    """Record an event in both audit_logs and the hash-linked SQLite ledger."""
    normalized_actor = str(actor)
    normalized_event = str(event)
    normalized_details = (
        details if isinstance(details, str) else _canonical_json(details)
    )

    with _AUDIT_LOCK:
        previous_entry_hash = _get_latest_entry_hash()

        core_payload = {
            "actor": normalized_actor,
            "event": normalized_event,
            "details": normalized_details,
            "previous_entry_hash": previous_entry_hash,
        }
        if metadata:
            core_payload["metadata"] = metadata

        payload_hash = _sha256_json(core_payload)
        ledger_payload = {
            **core_payload,
            "payload_hash": payload_hash,
        }

        add_audit(normalized_actor, normalized_event, normalized_details)
        add_ledger_entry(normalized_event, _canonical_json(ledger_payload))
        fabric_tx_id = _submit_to_fabric_gateway(ledger_payload)

    result = {
        "actor": normalized_actor,
        "event": normalized_event,
        "details": normalized_details,
        "previous_entry_hash": previous_entry_hash,
        "payload_hash": payload_hash,
    }
    if fabric_tx_id:
        result["fabric_tx_id"] = fabric_tx_id
    return result


def log_record_uploaded(
    actor,
    record_id,
    filename="",
    file_hash="",
    encrypted_file_hash="",
    cid="",
    record_type="General",
    patient_id="",
    details="",
    event_name=None,
):
    """Log a medical record upload event with plaintext & encrypted hashes in ledger metadata."""
    owner_id = str(patient_id or actor)
    metadata = {
        "record_id": str(record_id),
        "patient_id": owner_id,
        "filename": str(filename),
        "record_type": str(record_type or "General"),
        "file_hash": str(file_hash),
        "encrypted_file_hash": str(encrypted_file_hash),
        "cid": str(cid),
    }
    return log_event(
        actor,
        event_name or "RECORD_UPLOADED",
        _format_details(
            details,
            {
                "Record ID": record_id,
                "Type": record_type or "General",
                "Filename": filename,
                "SHA-256": file_hash,
                "Enc-SHA-256": encrypted_file_hash,
            },
        ),
        metadata=metadata,
    )


def get_record_ledger_commitments() -> dict:
    """Return authoritative upload commitments from the hash-linked ledger keyed by record_id."""
    commitments = {}
    entries = sorted(
        get_ledger(),
        key=lambda entry: entry.get("id") if isinstance(entry.get("id"), int) else -1,
    )
    for entry in entries:
        event_name = (entry.get("event") or "").strip().lower()
        if event_name != "record_uploaded":
            continue
        raw_data = entry.get("data")
        if not isinstance(raw_data, str):
            continue
        try:
            parsed = json.loads(raw_data)
        except (ValueError, TypeError):
            continue
        if not isinstance(parsed, dict):
            continue
        meta = parsed.get("metadata")
        if not isinstance(meta, dict):
            continue
        rid = meta.get("record_id")
        if rid and rid not in commitments:
            commitments[rid] = {
                **meta,
                "ledger_entry_id": entry.get("id"),
                "ledger_timestamp": entry.get("timestamp"),
                "ledger_entry_hash": entry.get("entry_hash"),
            }
    return commitments


def log_access_request(actor, record_id, patient_id="", details=""):
    """Log a request for access to a patient's record."""
    metadata = {
        "record_id": str(record_id),
        "patient_id": str(patient_id),
    }
    return log_event(
        actor,
        EVENT_ACCESS_REQUEST,
        _format_details(
            details,
            {"Record ID": record_id, "Patient ID": patient_id},
        ),
        metadata=metadata,
    )


def log_access_approved(actor, permission_id, record_id="", doctor_id="", details=""):
    """Log patient approval of an access request."""
    metadata = {
        "permission_id": str(permission_id),
        "record_id": str(record_id),
        "doctor_id": str(doctor_id),
    }
    return log_event(
        actor,
        EVENT_ACCESS_APPROVED,
        _format_details(
            details,
            {
                "Permission ID": permission_id,
                "Record ID": record_id,
                "Doctor ID": doctor_id,
            },
        ),
        metadata=metadata,
    )


def log_access_denied(actor, permission_id="", record_id="", reason="", details=""):
    """Log a denied access request or blocked authorization check."""
    metadata = {
        "permission_id": str(permission_id),
        "record_id": str(record_id),
        "reason": str(reason),
    }
    return log_event(
        actor,
        EVENT_ACCESS_DENIED,
        _format_details(
            details,
            {
                "Permission ID": permission_id,
                "Record ID": record_id,
                "Reason": reason,
            },
        ),
        metadata=metadata,
    )


def log_access_revoked(actor, permission_id, record_id="", doctor_id="", details=""):
    """Log revocation of a previously approved access permission."""
    metadata = {
        "permission_id": str(permission_id),
        "record_id": str(record_id),
        "doctor_id": str(doctor_id),
    }
    return log_event(
        actor,
        EVENT_ACCESS_REVOKED,
        _format_details(
            details,
            {
                "Permission ID": permission_id,
                "Record ID": record_id,
                "Doctor ID": doctor_id,
            },
        ),
        metadata=metadata,
    )


def log_record_viewed(actor, record_id, filename="", details=""):
    """Log retrieval/viewing of a decrypted medical record."""
    metadata = {
        "record_id": str(record_id),
        "filename": str(filename),
    }
    return log_event(
        actor,
        EVENT_RECORD_VIEWED,
        _format_details(
            details,
            {"Record ID": record_id, "Filename": filename},
        ),
        metadata=metadata,
    )


def log_unauthorized_access_attempt(
    actor, target="", attempted_action="", reason="", details=""
):
    """Log blocked or cross-role unauthorized access attempts."""
    metadata = {
        "target": str(target),
        "attempted_action": str(attempted_action),
        "reason": str(reason),
    }
    return log_event(
        actor,
        EVENT_UNAUTHORIZED_ACCESS_ATTEMPT,
        _format_details(
            details,
            {
                "Target": target,
                "Action": attempted_action,
                "Reason": reason,
            },
        ),
        metadata=metadata,
    )


def get_audit_logs():
    """Return normalized audit log rows suitable for Streamlit tables/metrics."""
    raw_logs = _db_get_audit_logs() or []
    normalized = []
    for row in raw_logs:
        item = _row_to_dict(row)
        extras = {
            k: v
            for k, v in item.items()
            if k not in {"id", "timestamp", "actor", "event", "details"}
        }
        normalized.append(
            {
                "id": item.get("id"),
                "timestamp": item.get("timestamp", ""),
                "actor": item.get("actor", ""),
                "event": item.get("event", ""),
                "details": item.get("details", ""),
                **extras,
            }
        )
    return normalized


def get_ledger():
    """Return normalized hash-linked SQLite ledger entries for UI display."""
    raw_entries = _db_get_ledger() or []
    normalized = []
    for row in raw_entries:
        item = _row_to_dict(row)
        extras = {
            k: v
            for k, v in item.items()
            if k
            not in {"id", "timestamp", "event", "data", "previous_hash", "entry_hash"}
        }
        normalized.append(
            {
                "id": item.get("id"),
                "timestamp": item.get("timestamp", ""),
                "event": item.get("event", ""),
                "data": item.get("data", ""),
                "previous_hash": item.get("previous_hash"),
                "entry_hash": item.get("entry_hash", ""),
                **extras,
            }
        )
    return normalized


def verify_ledger():
    """Verify hash-chain integrity and return a UI-friendly status dictionary.

    Checks both the SQLite ledger verifier from modules.database and, for
    entries recorded with payload hashes, verifies previous_entry_hash linkage
    and canonical SHA-256 payload digests without breaking legacy entries.
    """
    db_valid = bool(_db_verify_ledger())
    entries = sorted(
        get_ledger(),
        key=lambda entry: entry.get("id") if isinstance(entry.get("id"), int) else -1,
    )

    invalid_entry_ids = []
    issues = []

    for idx, entry in enumerate(entries):
        entry_id = entry.get("id")
        entry_issues = []

        expected_row_prev = (
            GENESIS_HASH
            if idx == 0
            else (entries[idx - 1].get("entry_hash") or GENESIS_HASH)
        )
        if "previous_hash" in entry and entry.get("previous_hash") != expected_row_prev:
            entry_issues.append("previous_hash does not match prior entry_hash")

        if all(k in entry for k in ("event", "data", "timestamp", "previous_hash", "entry_hash")):
            expected_entry_hash = hashlib.sha256(
                json.dumps(
                    [
                        entry["event"],
                        entry["data"],
                        entry["timestamp"],
                        entry["previous_hash"],
                    ],
                    sort_keys=True,
                ).encode()
            ).hexdigest()
            if entry.get("entry_hash") != expected_entry_hash:
                entry_issues.append("entry_hash mismatch")

        raw_data = entry.get("data")
        if isinstance(raw_data, str):
            try:
                parsed = json.loads(raw_data)
            except (ValueError, TypeError):
                parsed = None

            if isinstance(parsed, dict) and "payload_hash" in parsed:
                recorded_hash = parsed.get("payload_hash")
                core = {k: v for k, v in parsed.items() if k != "payload_hash"}
                if _sha256_json(core) != recorded_hash:
                    entry_issues.append("payload_hash mismatch")

                if "previous_entry_hash" in parsed:
                    expected_prev = (
                        GENESIS_HASH
                        if idx == 0
                        else (entries[idx - 1].get("entry_hash") or GENESIS_HASH)
                    )
                    if parsed.get("previous_entry_hash") != expected_prev:
                        entry_issues.append(
                            "payload previous_entry_hash does not match prior entry_hash"
                        )

        if entry_issues:
            invalid_entry_ids.append(entry_id)
            issues.append({"entry_id": entry_id, "reasons": entry_issues})

    is_valid = db_valid and not invalid_entry_ids
    total_entries = len(entries)

    if total_entries == 0:
        message = (
            "Hash-linked ledger is empty (no entries recorded yet)."
            if is_valid
            else "Hash-linked SQLite ledger verification failed."
        )
    elif is_valid:
        message = f"All {total_entries} ledger entries verified successfully."
    elif invalid_entry_ids:
        message = (
            f"Tampering detected in ledger entry ID(s): {invalid_entry_ids}."
        )
    else:
        message = (
            "Hash-linked SQLite ledger verification failed "
            "(entry hash or chain mismatch)."
        )

    return {
        "valid": is_valid,
        "status": "VALID" if is_valid else "INVALID",
        "total_entries": total_entries,
        "checked_entries": total_entries,
        "invalid_entry_ids": invalid_entry_ids,
        "issues": issues,
        "message": message,
        "storage_type": LEDGER_STORAGE_TYPE,
    }


def get_all_logs():
    """Backwards-compatible alias for get_audit_logs()."""
    return get_audit_logs()


def get_blockchain():
    """Backwards-compatible alias for get_ledger() (hash-linked SQLite ledger)."""
    return get_ledger()


def verify_blockchain():
    """Backwards-compatible boolean verifier for the hash-linked SQLite ledger."""
    return verify_ledger()["valid"]


def get_audit_summary():
    """Return high-level metrics and recent events for the Auditor dashboard."""
    logs = get_audit_logs()
    ledger_status = verify_ledger()

    return {
        "total_events": len(logs),
        "total_ledger_entries": ledger_status["total_entries"],
        "ledger_valid": ledger_status["valid"],
        "ledger_status": ledger_status["status"],
        "storage_type": LEDGER_STORAGE_TYPE,
        "recent_events": logs[:5],
    }


def verify_file_integrity(record_id):
    """Verify an encrypted medical record's stored SHA-256 hash."""
    from modules.storage import verify_record

    return verify_record(record_id)
