"""Encrypted medical record storage with optional Pinata IPFS pinning.

Only AES-256-GCM encrypted bytes are ever stored or sent to Pinata IPFS.
When PINATA_JWT is not configured in .env, records use local encrypted
storage with explicit `LOCAL-` identifiers (never labeled as real IPFS).
"""

import hashlib
import json
import os
import uuid
from pathlib import Path

import requests
from dotenv import load_dotenv

from modules.cadac import evaluate_access
from modules.database import add_record, get_record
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


def store_record(patient_id, filename, file_bytes, record_type="General"):
    initialize_storage()

    record_id = str(uuid.uuid4())
    encrypted_data = encrypt_file(file_bytes)
    file_path = UPLOAD_DIR / f"{record_id}.enc"
    file_path.write_bytes(encrypted_data)
    file_hash = hashlib.sha256(file_bytes).hexdigest()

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
        cid = "LOCAL-" + hashlib.sha256(encrypted_data).hexdigest()[:32]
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
        )
    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    return {
        "id": record_id,
        "filename": filename,
        "record_type": record_type or "General",
        "hash": file_hash,
        "cid": cid,
        "storage_backend": storage_backend,
        "status": status_msg,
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
    record = get_record(record_id)

    if not record:
        return False

    try:
        encrypted_data = _load_encrypted_payload(record)
        if encrypted_data is None:
            return False

        decrypted_data = decrypt_file(encrypted_data)
        actual_hash = hashlib.sha256(decrypted_data).hexdigest()

        return actual_hash == record["file_hash"]

    except Exception:
        return False
