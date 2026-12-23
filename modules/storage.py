"""Encrypted medical record storage with optional Pinata IPFS pinning.

Only AES-256-GCM encrypted bytes are ever stored or sent to Pinata IPFS.
When PINATA_JWT is not configured in .env, records use local encrypted
storage with explicit `LOCAL-` identifiers (never labeled as real IPFS).
"""

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import uuid

import requests
from dotenv import load_dotenv

from modules.audit import (
    get_record_ledger_commitments,
    log_event,
    log_record_uploaded,
    verify_ledger as verify_audit_ledger,
)
from modules.cadac import evaluate_access
from modules.database import (
    add_record,
    broadcast_alert,
    get_all_records,
    get_all_users_map,
    get_doctors_with_record_access,
    get_record,
    set_system_state,
)
from modules.security import decrypt_file, encrypt_file

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = ROOT / "uploads"
PINATA_PIN_URL = "https://api.pinata.cloud/pinning/pinFileToIPFS"
DEFAULT_PINATA_GATEWAY = "https://gateway.pinata.cloud/ipfs"

load_dotenv(ROOT / ".env", override=False)


def initialize_storage():
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def get_storage_status() -> dict:
    """Return honest configuration status for local vs Pinata IPFS storage."""
    jwt = os.environ.get("PINATA_JWT", "").strip()
    gateway = os.environ.get("PINATA_GATEWAY_URL", DEFAULT_PINATA_GATEWAY).strip() or DEFAULT_PINATA_GATEWAY
    return {
        "pinata_configured": bool(jwt),
        "backend": "Pinata IPFS (encrypted) + Local Cache" if jwt else "Local Encrypted Storage (Pinata not configured)",
        "gateway_url": gateway,
    }


def _pin_encrypted_to_pinata(
    encrypted_data: bytes,
    record_id: str,
    patient_id: str,
    jwt: str,
) -> str:
    metadata = json.dumps(
        {
            "name": f"ehr-{record_id}.enc",
            "keyvalues": {
                "patient_id": str(patient_id),
                "encryption": "AES-256-GCM",
            },
        }
    )
    response = requests.post(
        PINATA_PIN_URL,
        headers={"Authorization": f"Bearer {jwt}"},
        files={"file": (f"{record_id}.enc", encrypted_data, "application/octet-stream")},
        data={"pinataMetadata": metadata},
        timeout=30,
    )
    if response.status_code not in (200, 201):
        raise RuntimeError(f"Pinata IPFS upload failed (HTTP {response.status_code}).")
    payload = response.json()
    ipfs_hash = payload.get("IpfsHash")
    if not ipfs_hash or not isinstance(ipfs_hash, str):
        raise RuntimeError("Pinata response did not include an IpfsHash CID.")
    return ipfs_hash


def _fetch_encrypted_from_pinata(cid: str) -> bytes | None:
    if not cid or str(cid).startswith("LOCAL-"):
        return None
    gateway = (
        os.environ.get("PINATA_GATEWAY_URL", DEFAULT_PINATA_GATEWAY).strip()
        or DEFAULT_PINATA_GATEWAY
    ).rstrip("/")
    headers = {}
    gateway_token = os.environ.get("PINATA_GATEWAY_TOKEN", "").strip()
    if gateway_token:
        headers["x-pinata-gateway-token"] = gateway_token

    response = requests.get(f"{gateway}/{cid}", headers=headers, timeout=30)
    if response.status_code == 200:
        return response.content
    return None


def _load_encrypted_payload(record: dict) -> bytes | None:
    file_path = Path(record["filepath"])
    if file_path.is_file():
        return file_path.read_bytes()
    return _fetch_encrypted_from_pinata(record.get("cid", ""))


def store_record(
    patient_id,
    filename,
    file_bytes,
    record_type="General",
    log_ledger=False,
):
    initialize_storage()

    record_id = str(uuid.uuid4())
    encrypted_data = encrypt_file(file_bytes)
    file_path = UPLOAD_DIR / f"{record_id}.enc"
    file_path.write_bytes(encrypted_data)
    file_hash = hashlib.sha256(file_bytes).hexdigest()
    encrypted_hash = hashlib.sha256(encrypted_data).hexdigest()

    pinata_jwt = os.environ.get("PINATA_JWT", "").strip()
    if pinata_jwt:
        try:
            cid = _pin_encrypted_to_pinata(encrypted_data, record_id, patient_id, pinata_jwt)
            storage_backend = "pinata_ipfs"
            status_msg = "Encrypted and pinned to Pinata IPFS"
        except Exception:
            file_path.unlink(missing_ok=True)
            raise
    else:
        cid = "LOCAL-" + encrypted_hash[:32]
        storage_backend = "local_encrypted"
        status_msg = "Encrypted and stored locally (Pinata IPFS not configured)"

    try:
        add_record(
            record_id,
            patient_id,
            filename,
            str(file_path),
            file_hash,
            cid,
            record_type=record_type,
            encrypted_hash=encrypted_hash,
        )
    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    if log_ledger:
        log_record_uploaded(
            patient_id,
            record_id,
            filename=filename,
            file_hash=file_hash,
            encrypted_file_hash=encrypted_hash,
            cid=cid,
            record_type=record_type or "General",
            patient_id=patient_id,
        )

    return {
        "id": record_id,
        "filename": filename,
        "record_type": record_type or "General",
        "hash": file_hash,
        "encrypted_hash": encrypted_hash,
        "cid": cid,
        "storage_backend": storage_backend,
        "status": status_msg,
    }


def inspect_record_integrity(
    record_id: str,
    *,
    ledger_check: dict | None = None,
    commitments: dict | None = None,
) -> dict:
    """Compare encrypted file, database metadata, and hash-linked ledger commitment."""
    record = get_record(record_id)
    reasons = []
    if not record:
        return {
            "record_id": record_id,
            "valid": False,
            "status": "Tampered",
            "reasons": ["Record metadata is missing from the database."],
            "summary": "Record metadata missing from database.",
            "ledger_valid": False,
            "has_ledger_commitment": False,
        }

    ledger_res = ledger_check if ledger_check is not None else verify_audit_ledger()
    ledger_valid = bool(ledger_res.get("valid"))
    if not ledger_valid:
        reasons.append(f"Broken ledger entry detected: {ledger_res.get('message', 'Ledger verification failed')}")

    comm_map = commitments if commitments is not None else get_record_ledger_commitments()
    commitment = comm_map.get(record_id)

    encrypted_data = None
    try:
        encrypted_data = _load_encrypted_payload(record)
    except Exception:
        encrypted_data = None

    if encrypted_data is None:
        reasons.append("Encrypted record file is missing or unreachable in storage.")
    else:
        actual_encrypted_hash = hashlib.sha256(encrypted_data).hexdigest()
        db_encrypted_hash = record.get("encrypted_hash")
        if db_encrypted_hash and actual_encrypted_hash != db_encrypted_hash:
            reasons.append("Encrypted file SHA-256 does not match database record.")

        try:
            decrypted_data = decrypt_file(encrypted_data)
            actual_file_hash = hashlib.sha256(decrypted_data).hexdigest()
            if actual_file_hash != record.get("file_hash"):
                reasons.append("Decrypted file SHA-256 does not match database record.")
        except Exception:
            actual_file_hash = None
            reasons.append("Encrypted file failed AES-256-GCM authentication tag check (modified or corrupted).")

        if commitment:
            if commitment.get("file_hash") and record.get("file_hash") != commitment.get("file_hash"):
                reasons.append("Database file_hash was altered relative to the ledger commitment.")
            if (
                commitment.get("encrypted_file_hash")
                and (
                    actual_encrypted_hash != commitment.get("encrypted_file_hash")
                    or (db_encrypted_hash and db_encrypted_hash != commitment.get("encrypted_file_hash"))
                )
            ):
                reasons.append("Encrypted-file SHA-256 does not match the ledger commitment.")
            if commitment.get("patient_id") and record.get("patient_id") != commitment.get("patient_id"):
                reasons.append("Database patient_id was altered relative to the ledger commitment.")
            if commitment.get("filename") and record.get("filename") != commitment.get("filename"):
                reasons.append("Database filename was altered relative to the ledger commitment.")
            if commitment.get("cid") and record.get("cid") != commitment.get("cid"):
                reasons.append("Database storage CID was altered relative to the ledger commitment.")
    if encrypted_data is None and commitment:
        if commitment.get("file_hash") and record.get("file_hash") != commitment.get("file_hash"):
            reasons.append("Database file_hash also differs from ledger commitment.")

    unique_reasons = list(dict.fromkeys(reasons))
    is_valid = len(unique_reasons) == 0
    return {
        "record_id": record_id,
        "valid": is_valid,
        "status": "Verified" if is_valid else "Tampered",
        "reasons": unique_reasons,
        "summary": "All file, database, and ledger checks passed." if is_valid else "; ".join(unique_reasons),
        "ledger_valid": ledger_valid,
        "has_ledger_commitment": commitment is not None,
    }


def raise_tamper_alert_for_record(record: dict, reasons: list[str] | str, actor_id: str = "SYSTEM") -> list[int]:
    """Create one deduplicated tamper alert for Patient, authorized Doctors, Auditor, and Host."""
    if not record:
        return []
    reason_list = [reasons] if isinstance(reasons, str) else list(reasons or ["Integrity verification failed"])
    reason_text = "; ".join(dict.fromkeys(str(r) for r in reason_list if r))
    issue_sig = hashlib.sha256(reason_text.encode("utf-8")).hexdigest()[:16]
    dedup_key = f"TAMPER:{record['id']}:{issue_sig}"

    users_map = get_all_users_map()
    patient_info = users_map.get(record.get("patient_id"), {})
    patient_name = patient_info.get("full_name") or record.get("patient_id")
    doctor_ids = get_doctors_with_record_access(record["id"])
    target_roles = ["patient", "auditor", "admin"]
    if doctor_ids:
        target_roles.append("doctor")

    message = (
        f"Tamper detected on {record['filename']} ({record['id']}) for patient "
        f"{patient_name} ({record['patient_id']}): {reason_text}"
    )

    created_ids = broadcast_alert(
        "CRITICAL",
        "TAMPER_DETECTED",
        tuple(target_roles),
        message,
        target_user_id=record.get("patient_id"),
        record_id=record.get("id"),
        actor_id=actor_id,
        dedup_key=dedup_key,
        target_doctor_ids=doctor_ids,
    )
    if created_ids:
        log_event(
            actor_id,
            "INTEGRITY_CHECK_FAILED",
            f"Record ID: {record['id']} | Patient: {record['patient_id']} | {reason_text}",
        )
    return created_ids


def run_integrity_scan(actor_id: str = "SYSTEM", *, update_timestamp: bool = True) -> dict:
    """Verify ledger + all medical records and emit deduplicated alerts for any failures."""
    checked_at = datetime.now().isoformat()
    ledger_check = verify_audit_ledger()
    commitments = get_record_ledger_commitments()
    records = get_all_records()
    users_map = get_all_users_map()

    results = []
    verified_count = 0
    tampered_count = 0

    for record in records:
        res = inspect_record_integrity(
            record["id"],
            ledger_check=ledger_check,
            commitments=commitments,
        )
        patient_name = users_map.get(record["patient_id"], {}).get("full_name") or record["patient_id"]
        row_result = {
            "record_id": record["id"],
            "filename": record["filename"],
            "patient_id": record["patient_id"],
            "patient_name": patient_name,
            "record_type": record.get("record_type") or "General",
            "status": res["status"],
            "valid": res["valid"],
            "summary": res["summary"],
            "reasons": res["reasons"],
            "checked_at": checked_at,
        }
        results.append(row_result)
        if res["valid"]:
            verified_count += 1
        else:
            tampered_count += 1
            raise_tamper_alert_for_record(record, res["reasons"], actor_id=actor_id)

    if update_timestamp:
        set_system_state("last_records_check_at", checked_at)
        set_system_state("last_ledger_check_at", checked_at)

    return {
        "checked_at": checked_at,
        "total_records": len(records),
        "verified_count": verified_count,
        "tampered_count": tampered_count,
        "ledger_check": ledger_check,
        "results": results,
    }


def retrieve_record(
    record_id,
    user=None,
    permission=None,
    context=None,
    required_role=None,
):
    record = get_record(record_id)

    if not record:
        return None

    decision = evaluate_access(
        user,
        record,
        permission=permission,
        context=context,
        required_role=required_role,
    )
    if not decision.get("allowed"):
        return None

    integrity = inspect_record_integrity(record_id)
    if not integrity.get("valid"):
        actor_id = user.get("id") if isinstance(user, dict) else "SYSTEM"
        raise_tamper_alert_for_record(record, integrity.get("reasons", []), actor_id=actor_id)
        return None

    try:
        encrypted_data = _load_encrypted_payload(record)
        if encrypted_data is None:
            return None

        decrypted_data = decrypt_file(encrypted_data)
        actual_hash = hashlib.sha256(decrypted_data).hexdigest()

        if actual_hash != record["file_hash"]:
            return None

        return decrypted_data

    except Exception:
        return None


def verify_record(record_id):
    return inspect_record_integrity(record_id)["valid"]
