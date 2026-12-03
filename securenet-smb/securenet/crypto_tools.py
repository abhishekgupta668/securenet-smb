"""Module 3 - Encryption: authenticated file encryption, password hashing, integrity manifest.

* File encryption: Fernet (AES-128-CBC + HMAC-SHA256, authenticated) with a key derived
  from a passphrase using PBKDF2-HMAC-SHA256 (480k iterations, random 16-byte salt).
* Password storage: salted PBKDF2-HMAC-SHA256, constant-time comparison.
* Integrity: SHA-256 manifest to detect modified files.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .logger import EvidenceLogger

MAGIC = b"SNSMB1"
ITERATIONS = 480_000
log = EvidenceLogger("encryption")


def _key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))


def encrypt_file(src, dst, passphrase):
    salt = os.urandom(16)
    token = Fernet(_key(passphrase, salt)).encrypt(Path(src).read_bytes())
    Path(dst).write_bytes(MAGIC + salt + token)
    log.log("file_encrypted", source=str(src), output=str(dst), bytes=len(token))


def decrypt_file(src, dst, passphrase):
    raw = Path(src).read_bytes()
    if not raw.startswith(MAGIC):
        raise ValueError("not a SecureNet encrypted file")
    salt, token = raw[len(MAGIC):len(MAGIC) + 16], raw[len(MAGIC) + 16:]
    try:
        data = Fernet(_key(passphrase, salt)).decrypt(token)
    except InvalidToken:
        log.log("decrypt_failed", "WARNING", file=str(src),
                reason="wrong passphrase or ciphertext tampered")
        raise
    Path(dst).write_bytes(data)
    log.log("file_decrypted", source=str(src), output=str(dst))


def hash_password(password: str, iterations: int = 310_000) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    _, iters, salt, digest = stored.split("$")
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
    return hmac.compare_digest(dk.hex(), digest)


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(folder, out="reports/integrity_manifest.json"):
    files = sorted(p for p in Path(folder).rglob("*") if p.is_file())
    manifest = {str(p): sha256_file(p) for p in files}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(manifest, indent=2))
    log.log("manifest_built", folder=str(folder), files=len(manifest))
    return manifest


def verify_manifest(manifest_path="reports/integrity_manifest.json"):
    """Return list of paths that were modified or are missing."""
    bad = []
    for path, digest in json.loads(Path(manifest_path).read_text()).items():
        if not Path(path).exists() or sha256_file(path) != digest:
            bad.append(path)
    log.log("manifest_verified", "WARNING" if bad else "INFO", modified=bad)
    return bad
