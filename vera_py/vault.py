"""VERA3 / VERA2 AES-256-GCM + AAD Vault — byte-compatible with app.js Web Crypto.

Uses OWASP-baseline 600,000 PBKDF2-HMAC-SHA256 iterations with Associated
Authenticated Data (AAD) binding the envelope header (`VERA3:<iters>:<salt>`).
Backwards-compatible decryption for legacy `VERA2:` payloads.
"""

from __future__ import annotations

import base64
import secrets

V3_ITERATIONS = 600_000
V2_ITERATIONS = 120_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 2_000_000


def _require_crypto():
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as exc:
        raise RuntimeError(
            "Install 'cryptography' (pip install -r requirements.txt) to use the AES-256-GCM vault."
        ) from exc
    return hashes, AESGCM, PBKDF2HMAC


def _derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    hashes, _, PBKDF2HMAC = _require_crypto()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_string(plaintext: str, passphrase: str, iterations: int = V3_ITERATIONS) -> str:
    """Encrypt plaintext into a browser-compatible `VERA3:` AES-256-GCM payload."""
    if not plaintext or not passphrase:
        raise ValueError("Both plaintext and passphrase are required.")
    if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
        raise ValueError(f"Iterations must be between {MIN_ITERATIONS} and {MAX_ITERATIONS}.")
    _, AESGCM, _ = _require_crypto()
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    aad = f"VERA3:{iterations}:{salt_b64}".encode("ascii")
    key = _derive_key(passphrase, salt, iterations)
    ciphertext = AESGCM(key).encrypt(iv, plaintext.encode("utf-8"), aad)
    iv_b64 = base64.b64encode(iv).decode("ascii")
    ct_b64 = base64.b64encode(ciphertext).decode("ascii")
    return f"VERA3:{iterations}:{salt_b64}:{iv_b64}:{ct_b64}"


def decrypt_string(envelope: str, passphrase: str) -> str:
    """Decrypt a `VERA3:` (or legacy `VERA2:`) payload and verify integrity."""
    raw = str(envelope or "").strip()
    if not raw or not passphrase:
        raise ValueError("Both ciphertext envelope and passphrase are required.")
    _, AESGCM, _ = _require_crypto()

    if raw.startswith("VERA3:"):
        parts = raw.split(":")
        if len(parts) != 5:
            raise ValueError("Invalid VERA3 envelope structure.")
        _, iter_str, salt_b64, iv_b64, ct_b64 = parts
        iterations = int(iter_str)
        if not (MIN_ITERATIONS <= iterations <= MAX_ITERATIONS):
            raise ValueError("Iteration count out of allowed safe bounds.")
        salt = base64.b64decode(salt_b64, validate=True)
        iv = base64.b64decode(iv_b64, validate=True)
        ct = base64.b64decode(ct_b64, validate=True)
        aad = f"VERA3:{iterations}:{salt_b64}".encode("ascii")
        key = _derive_key(passphrase, salt, iterations)
        pt = AESGCM(key).decrypt(iv, ct, aad)
        return pt.decode("utf-8")

    if raw.startswith("VERA2:"):
        parts = raw.split(":")
        if len(parts) != 4:
            raise ValueError("Invalid VERA2 envelope structure.")
        _, salt_b64, iv_b64, ct_b64 = parts
        salt = base64.b64decode(salt_b64, validate=True)
        iv = base64.b64decode(iv_b64, validate=True)
        ct = base64.b64decode(ct_b64, validate=True)
        key = _derive_key(passphrase, salt, V2_ITERATIONS)
        pt = AESGCM(key).decrypt(iv, ct, None)
        return pt.decode("utf-8")

    raise ValueError("Unsupported envelope prefix (expected VERA3: or VERA2:).")
