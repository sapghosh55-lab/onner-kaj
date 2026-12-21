"""Secure encrypted file storage, integrity verification, and ledger recording.

Note: Ledger entries are recorded in a local hash-linked ledger simulation
via ``modules.database``; this is not a real decentralized blockchain.
"""

import hmac
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag

from modules import audit
from modules import database as db
from modules.security import calculate_hash, decrypt_file, encrypt_file

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = ROOT / "uploads"


def _resolve_record_path(stored_path: str) -> Path:
    """Resolve a stored record filepath and ensure it stays inside UPLOAD_DIR."""
    upload_root = UPLOAD_DIR.resolve()
    candidate = Path(stored_path)
    if not candidate.is_absolute():
        candidate = ROOT / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(upload_root)
    except ValueError as exc:
        raise ValueError(f"Record path escapes upload directory: {stored_path}") from exc
    return resolved


def _generate_unique_record_id() -> str:
    """Generate a unique uppercase record ID not present in DB or uploads."""
    for _ in range(100):
        candidate = str(uuid.uuid4())[:8].upper()
        if db.get_record(candidate) is None and not (UPLOAD_DIR / f"{candidate}.enc").exists():
            return candidate
    raise RuntimeError("Unable to generate a unique record ID")


def store_record(patient_id, filename, raw_bytes):
    """Encrypt, hash, persist a medical record, and record ledger/audit entries.

    Returns:
        tuple[str, str]: ``(record_id, cid)``
    """
    if not str(patient_id).strip():
        raise ValueError("patient_id must be a non-empty string")
    if not str(filename).strip():
        raise ValueError("filename must be a non-empty string")
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise TypeError("raw_bytes must be bytes or bytearray")

    safe_filename = Path(str(filename)).name
    if not safe_filename:
        raise ValueError("filename must contain a valid file name")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    encrypted = encrypt_file(bytes(raw_bytes))
    file_hash = calculate_hash(encrypted)
    cid = "CID-" + file_hash[:24]

    record_id = _generate_unique_record_id()
    filepath = (UPLOAD_DIR / f"{record_id}.enc").resolve()

    # Exclusive create ensures existing encrypted files are never overwritten.
    with filepath.open("xb") as f:
        f.write(encrypted)

    try:
        db.add_record(
            record_id,
            patient_id,
            safe_filename,
            str(filepath),
            file_hash,
            cid,
        )
    except Exception:
        filepath.unlink(missing_ok=True)
        raise

    # Local hash-linked ledger simulation entry (contains record ID, patient ID,
    # CID, encrypted file hash; timestamp and chain hashes added by database.py).
    db.add_ledger_entry(
        "RECORD_STORED",
        f"{record_id}|{patient_id}|{cid}|{file_hash}",
    )

    audit.log_event(
        patient_id,
        "RECORD_UPLOADED",
        f"Record ID: {record_id}, File: {safe_filename}, CID: {cid}",
    )

    return record_id, cid


def verify_integrity(record_id):
    """Verify the SHA-256 hash of a stored encrypted record against metadata."""
    record = db.get_record(record_id)
    if not record:
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Record not found: {record_id}",
        )
        return False

    try:
        filepath = _resolve_record_path(record["filepath"])
    except ValueError:
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Invalid filepath for record: {record_id}",
        )
        return False

    if not filepath.is_file():
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Encrypted file missing for record: {record_id}",
        )
        return False

    encrypted = filepath.read_bytes()
    current_hash = calculate_hash(encrypted)

    if not hmac.compare_digest(current_hash, record["file_hash"]):
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Hash mismatch for record: {record_id}",
        )
        return False

    return True


def retrieve_record(record_id):
    """Verify integrity and return decrypted bytes, or None if verification fails.

    Reads the encrypted payload once to avoid a check-then-use race condition,
    and never returns data when integrity verification or decryption fails.
    """
    record = db.get_record(record_id)
    if not record:
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Retrieve denied (record not found): {record_id}",
        )
        return None

    try:
        filepath = _resolve_record_path(record["filepath"])
    except ValueError:
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Retrieve denied (invalid filepath): {record_id}",
        )
        return None

    if not filepath.is_file():
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Retrieve denied (encrypted file missing): {record_id}",
        )
        return None

    encrypted = filepath.read_bytes()
    current_hash = calculate_hash(encrypted)

    if not hmac.compare_digest(current_hash, record["file_hash"]):
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Retrieve denied (hash mismatch): {record_id}",
        )
        return None

    try:
        plaintext = decrypt_file(encrypted)
    except (InvalidTag, ValueError):
        audit.log_event(
            "SYSTEM",
            "INTEGRITY_CHECK_FAILED",
            f"Retrieve denied (decryption failed): {record_id}",
        )
        return None

    audit.log_event(
        record["patient_id"],
        "RECORD_RETRIEVED",
        f"Record ID: {record_id}, File: {record['filename']}",
    )

    return plaintext


def tamper_record(record_id):
    """Simulate tampering by appending bytes to a stored encrypted file."""
    record = db.get_record(record_id)
    if not record:
        return False

    try:
        filepath = _resolve_record_path(record["filepath"])
    except ValueError:
        return False

    if not filepath.is_file():
        return False

    with filepath.open("ab") as f:
        f.write(b"TAMPERED")

    audit.log_event(
        "SYSTEM",
        "TAMPER_TEST",
        f"Record modified: {record_id}",
    )

    return True
