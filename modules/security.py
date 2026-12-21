import hashlib
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROOT = Path(__file__).resolve().parent.parent
KEY_PATH = ROOT / "database" / "encryption.key"
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


def get_key() -> bytes:
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)

    try:
        key = KEY_PATH.read_bytes()
    except FileNotFoundError:
        key = secrets.token_bytes(KEY_SIZE)
        try:
            file_descriptor = os.open(
                str(KEY_PATH),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError:
            key = KEY_PATH.read_bytes()
        else:
            try:
                with os.fdopen(file_descriptor, "wb") as key_file:
                    key_file.write(key)
                    key_file.flush()
                    os.fsync(key_file.fileno())
            except OSError:
                KEY_PATH.unlink(missing_ok=True)
                raise

    if len(key) != KEY_SIZE:
        raise ValueError("The persisted encryption key is invalid.")

    return key


def encrypt_file(data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Data to encrypt must be bytes-like.")

    nonce = secrets.token_bytes(NONCE_SIZE)
    encrypted = AESGCM(get_key()).encrypt(nonce, bytes(data), None)
    return nonce + encrypted


def decrypt_file(data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Encrypted data must be bytes-like.")

    encrypted_data = bytes(data)
    if len(encrypted_data) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Encrypted data is truncated or invalid.")

    nonce = encrypted_data[:NONCE_SIZE]
    ciphertext = encrypted_data[NONCE_SIZE:]

    try:
        return AESGCM(get_key()).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Encrypted data failed authentication.") from None


def calculate_hash(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Data to hash must be bytes-like.")

    return hashlib.sha256(data).hexdigest()
