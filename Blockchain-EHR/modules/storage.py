
import uuid
from pathlib import Path

from modules.security import encrypt_file, decrypt_file, calculate_hash
from modules import database as db

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = ROOT / "uploads"


def store_record(patient_id, filename, raw_bytes):
    UPLOAD_DIR.mkdir(exist_ok=True)

    encrypted = encrypt_file(raw_bytes)
    file_hash = calculate_hash(encrypted)

    record_id = str(uuid.uuid4())[:8].upper()
    cid = "CID-" + file_hash[:24]

    filepath = UPLOAD_DIR / f"{record_id}.enc"
    filepath.write_bytes(encrypted)

    db.add_record(
        record_id,
        patient_id,
        filename,
        str(filepath),
        file_hash,
        cid
    )

    db.add_ledger_entry(
        "RECORD_STORED",
        f"{record_id}|{patient_id}|{cid}|{file_hash}"
    )

    db.add_audit(
        patient_id,
        "RECORD_UPLOADED",
        f"Record ID: {record_id}"
    )

    return record_id, cid


def verify_integrity(record_id):
    record = db.get_record(record_id)

    if not record:
        return False

    filepath = Path(record["filepath"])

    if not filepath.exists():
        return False

    encrypted = filepath.read_bytes()
    current_hash = calculate_hash(encrypted)

    return current_hash == record["file_hash"]


def retrieve_record(record_id):
    record = db.get_record(record_id)

    if not record or not verify_integrity(record_id):
        return None

    encrypted = Path(record["filepath"]).read_bytes()

    return decrypt_file(encrypted)


def tamper_record(record_id):
    record = db.get_record(record_id)

    if not record:
        return False

    filepath = Path(record["filepath"])

    if not filepath.exists():
        return False

    with open(filepath, "ab") as f:
        f.write(b"TAMPERED")

    db.add_audit(
        "SYSTEM",
        "TAMPER_TEST",
        f"Record modified: {record_id}"
    )

    return True
