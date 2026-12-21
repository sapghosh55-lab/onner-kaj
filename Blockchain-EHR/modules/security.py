
import os
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
KEY_PATH = ROOT / "database" / "encryption.key"


def get_key():
    KEY_PATH.parent.mkdir(exist_ok=True)

    if KEY_PATH.exists():
        return KEY_PATH.read_bytes()

    key = AESGCM.generate_key(bit_length=256)
    with open(KEY_PATH, "xb") as f:
        f.write(key)

    return key


def encrypt_file(data: bytes) -> bytes:
    aes = AESGCM(get_key())
    nonce = os.urandom(12)
    encrypted = aes.encrypt(nonce, data, None)
    return nonce + encrypted


def decrypt_file(data: bytes) -> bytes:
    aes = AESGCM(get_key())
    nonce = data[:12]
    ciphertext = data[12:]
    return aes.decrypt(nonce, ciphertext, None)


def calculate_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
