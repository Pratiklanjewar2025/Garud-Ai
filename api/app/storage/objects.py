"""MinIO quarantine with authenticated client-side encryption at rest."""
import hashlib
import io
import os
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from minio import Minio

from api.app.config import settings


def client():
    cfg = settings()
    return Minio(cfg.minio_endpoint, access_key=cfg.minio_access_key, secret_key=cfg.minio_secret_key,
                 secure=False, region="us-east-1")


def object_key(sha256: str) -> str:
    return f"sha256/{sha256[:2]}/{sha256}.apk.enc"


def upload_encrypted(path: str, digest: str) -> str:
    cfg = settings()
    key = object_key(digest)
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(cfg.artifact_key), modes.GCM(nonce)).encryptor()
    with tempfile.NamedTemporaryFile(prefix="garud-encrypted-", delete=False) as target:
        encrypted = target.name
        target.write(nonce)
        with open(path, "rb") as source:
            while chunk := source.read(1024 * 1024):
                target.write(cipher.update(chunk))
        target.write(cipher.finalize())
        target.write(cipher.tag)
    try:
        with open(encrypted, "rb") as source:
            client().put_object(cfg.minio_bucket, key, source, os.path.getsize(encrypted), content_type="application/octet-stream")
    finally:
        os.unlink(encrypted)
    return key


def upload_artifact(raw: bytes, run_id: str, kind: str) -> tuple[str, str]:
    """Encrypt a versioned analyzer artifact under its run; return key and cleartext hash."""
    digest = hashlib.sha256(raw).hexdigest()
    key = f"runs/{run_id}/{kind}/{digest}.enc"
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(settings().artifact_key), modes.GCM(nonce)).encryptor()
    blob = nonce + cipher.update(raw) + cipher.finalize() + cipher.tag
    client().put_object(settings().minio_bucket, key, io.BytesIO(blob), len(blob), content_type="application/octet-stream")
    return key, digest


def read_decrypted(key: str, expected_sha256: str, max_bytes: int | None = None) -> bytes:
    cfg = settings()
    max_bytes = max_bytes or cfg.max_apk_bytes
    obj = client().get_object(cfg.minio_bucket, key)
    try:
        blob = obj.read(max_bytes + 29)
    finally:
        obj.close()
        obj.release_conn()
    if len(blob) < 28 or len(blob) > max_bytes + 28:
        raise ValueError("Stored artifact size invalid")
    nonce, ciphertext, tag = blob[:12], blob[12:-16], blob[-16:]
    decryptor = Cipher(algorithms.AES(cfg.artifact_key), modes.GCM(nonce, tag)).decryptor()
    raw = decryptor.update(ciphertext) + decryptor.finalize()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("Stored artifact hash mismatch")
    return raw
