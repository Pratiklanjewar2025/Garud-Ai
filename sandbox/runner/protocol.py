"""Short-lived, replay-resistant runner RPC signatures and opaque job leases."""
import hashlib
import hmac
import os
import time
from uuid import uuid4


def enabled():
    return os.getenv("RUNNER_ENABLED", "false").lower() == "true" and len(os.getenv("RUNNER_SHARED_KEY", "")) >= 32 and len(os.getenv("RUNNER_LEASE_KEY", "")) >= 32


def signature(key: str, method: str, path: str, timestamp: str, nonce: str, body: bytes = b""):
    digest = hashlib.sha256(body).hexdigest()
    message = "\n".join((method.upper(), path, timestamp, nonce, digest)).encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def verify(key: str, method: str, path: str, timestamp: str, nonce: str, body: bytes, provided: str, now=None):
    now = int(now or time.time())
    try:
        stamp = int(timestamp)
    except ValueError:
        return False
    return (len(nonce) >= 24 and abs(now - stamp) <= 60 and
            hmac.compare_digest(signature(key, method, path, timestamp, nonce, body), provided))


def issue_lease(key: str, job_id: str, run_id: str, runner_id: str, profile_hash: str, ttl=90):
    import jwt
    now = int(time.time())
    return jwt.encode({"sub": job_id, "run_id": run_id, "runner_id": runner_id,
                       "profile_sha256": profile_hash, "iat": now, "exp": now + ttl, "jti": str(uuid4())}, key, algorithm="HS256")


def read_lease(key: str, token: str, job_id: str, runner_id: str):
    import jwt
    claims = jwt.decode(token, key, algorithms=["HS256"], options={"require": ["exp", "iat", "jti", "sub"]})
    if claims["sub"] != job_id or claims["runner_id"] != runner_id:
        raise ValueError("Lease scope mismatch")
    return claims
