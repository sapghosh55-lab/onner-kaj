"""Zero-Knowledge Proof (Schnorr Fiat-Shamir) identity and commitment utilities.

Uses a 2048-bit RFC 3526 MODP Group 14 safe prime for Schnorr non-interactive
zero-knowledge proofs (NIZK) and SHA-256 commitments for record integrity.

Research honesty note: In browser-only deployments without an external hardware
wallet, the Host session may verify a server-assisted proof using an encrypted
credential witness; for strict client-held zero-knowledge isolation, move proof
generation to a client-side wallet/extension.
"""

from __future__ import annotations

import hashlib
import secrets

# RFC 3526 Group 14 (2048-bit MODP safe prime P = 2*Q + 1, generator G = 2)
_RFC3526_2048_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(_RFC3526_2048_HEX, 16)
Q = (P - 1) // 2
G = 2


def _challenge(public_int: int, commitment_int: int, context: str) -> int:
    payload = f"{G:x}|{public_int:x}|{commitment_int:x}|{context}".encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    return int(digest, 16) % Q


def generate_zkp_keypair() -> tuple[str, str]:
    """Generate a Schnorr keypair ``(private_hex, public_hex)``."""
    private_int = 1 + secrets.randbelow(Q - 1)
    public_int = pow(G, private_int, P)
    return format(private_int, "x"), format(public_int, "x")


def create_schnorr_proof(private_hex: str, public_hex: str, context: str) -> dict:
    """Create a Fiat-Shamir Schnorr NIZK proof of knowledge for ``private_hex``."""
    if not private_hex or not public_hex or not context:
        raise ValueError("private_hex, public_hex, and context are required.")

    x = int(private_hex, 16)
    y = int(public_hex, 16)
    if pow(G, x, P) != y:
        raise ValueError("Private witness does not match public key.")

    k = 1 + secrets.randbelow(Q - 1)
    r = pow(G, k, P)
    c = _challenge(y, r, context)
    s = (k + c * x) % Q
    return {
        "scheme": "Schnorr-FiatShamir-MODP2048",
        "R": format(r, "x"),
        "s": format(s, "x"),
        "context": str(context),
    }


def verify_schnorr_proof(
    public_hex: str,
    proof: dict,
    expected_context: str,
) -> tuple[bool, str]:
    """Verify a Schnorr NIZK proof against ``public_hex`` and ``expected_context``."""
    if not public_hex or not isinstance(proof, dict) or not expected_context:
        return False, "Missing ZKP public key, proof, or context"

    if proof.get("context") != expected_context:
        return False, "ZKP context mismatch"

    try:
        y = int(str(public_hex), 16)
        r = int(str(proof.get("R", "")), 16)
        s = int(str(proof.get("s", "")), 16)
    except ValueError:
        return False, "Malformed ZKP numeric values"

    if not (1 < y < P and 1 < r < P and 0 <= s < Q):
        return False, "ZKP values out of group bounds"

    c = _challenge(y, r, expected_context)
    lhs = pow(G, s, P)
    rhs = (r * pow(y, c, P)) % P
    if lhs == rhs:
        return True, "ZKP identity proof verified"
    return False, "ZKP mathematical verification failed"


def create_record_commitment(file_hash_hex: str, blinding_hex: str | None = None) -> dict:
    """Create a salted SHA-256 commitment to a record hash without revealing content."""
    if not file_hash_hex:
        raise ValueError("file_hash_hex is required.")
    nonce = blinding_hex or secrets.token_hex(16)
    commitment = hashlib.sha256(f"{file_hash_hex}:{nonce}".encode("utf-8")).hexdigest()
    return {"commitment": commitment, "blinding": nonce}


def verify_record_commitment(file_hash_hex: str, commitment_hex: str, blinding_hex: str) -> bool:
    """Verify a salted SHA-256 record commitment."""
    if not file_hash_hex or not commitment_hex or not blinding_hex:
        return False
    expected = hashlib.sha256(f"{file_hash_hex}:{blinding_hex}".encode("utf-8")).hexdigest()
    return secrets.compare_digest(expected, commitment_hex)
