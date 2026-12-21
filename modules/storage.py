
import uuid
import hashlib
from pathlib import Path

from modules.cadac import evaluate_access
from modules.security import encrypt_file, decrypt_file
from modules.database import add_record, get_record

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = ROOT / "uploads"


def initialize_storage():
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def store_record(patient_id, filename, file_bytes):
    initialize_storage()

    record_id = str(uuid.uuid4())

    encrypted_data = encrypt_file(file_bytes)

    file_path = UPLOAD_DIR / f"{record_id}.enc"

    file_path.write_bytes(encrypted_data)

    file_hash = hashlib.sha256(file_bytes).hexdigest()

    cid = "LOCAL-" + hashlib.sha256(
        encrypted_data
    ).hexdigest()[:32]

    try:
        add_record(
            record_id,
            patient_id,
            filename,
            str(file_path),
            file_hash,
            cid
        )
    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    return {
        "id": record_id,
        "filename": filename,
        "hash": file_hash,
        "cid": cid,
        "status": "Encrypted and stored successfully"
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

    file_path = Path(record["filepath"])

    if not file_path.exists():
        return None

    try:
        encrypted_data = file_path.read_bytes()

        decrypted_data = decrypt_file(encrypted_data)

        actual_hash = hashlib.sha256(
            decrypted_data
        ).hexdigest()

        if actual_hash != record["file_hash"]:
            return None

        return decrypted_data

    except Exception:
        return None


def verify_record(record_id):
    record = get_record(record_id)

    if not record:
        return False

    file_path = Path(record["filepath"])

    if not file_path.exists():
        return False

    try:
        decrypted_data = decrypt_file(file_path.read_bytes())

        actual_hash = hashlib.sha256(
            decrypted_data
        ).hexdigest()

        return actual_hash == record["file_hash"]

    except Exception:
        return False
