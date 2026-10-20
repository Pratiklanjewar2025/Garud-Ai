import hashlib
import ipaddress
import secrets
from datetime import timedelta
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from fastapi import Depends, Header, Request
from redis import Redis

from api.app.config import settings
from api.app.db import get_db, utcnow
from api.app.errors import Problem

HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=2)
ACCESS_SECONDS = 15 * 60
REFRESH_DAYS = 7


def hash_password(password: str) -> str:
    if len(password) < 12 or len(password) > 256:
        raise ValueError("Password must be 12–256 characters")
    return HASHER.hash(password)


def verify_password(stored: str, password: str) -> bool:
    try:
        return HASHER.verify(stored, password)
    except (VerifyMismatchError, VerificationError):
        return False


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_access_token(user_id: UUID, session_id: UUID, jti: UUID | None = None) -> tuple[str, UUID]:
    now = utcnow()
    jti = jti or uuid4()
    encoded = jwt.encode(
        {"sub": str(user_id), "sid": str(session_id), "jti": str(jti),
         "iss": "garud-ai", "aud": "garud-api", "iat": now, "exp": now + timedelta(seconds=ACCESS_SECONDS)},
        settings().jwt_key, algorithm="HS256",
    )
    return encoded, jti


def decode_access(token: str) -> dict:
    try:
        return jwt.decode(token, settings().jwt_key, algorithms=["HS256"], audience="garud-api", issuer="garud-ai")
    except jwt.PyJWTError:
        raise Problem(401, "UNAUTHORIZED", "Invalid or expired access token")


def rate_limit(key: str, limit: int, window_seconds: int = 60):
    try:
        client = Redis.from_url(settings().redis_url, socket_connect_timeout=2, socket_timeout=2)
        count = client.incr(key)
        if count == 1:
            client.expire(key, window_seconds)
        if count > limit:
            raise Problem(429, "RATE_LIMITED", "Too many requests", retryable=True)
    except Problem:
        raise
    except Exception:
        raise Problem(503, "RATE_LIMIT_UNAVAILABLE", "Rate limit service unavailable", retryable=True)


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",", 1)[0].strip()
    if forwarded:
        try:
            return str(ipaddress.ip_address(forwarded))
        except ValueError:
            pass
    return request.client.host if request.client else "unknown"


def current_user(request: Request, authorization: str | None = Header(default=None), conn=Depends(get_db)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise Problem(401, "UNAUTHORIZED", "Bearer token required")
    claims = decode_access(authorization[7:])
    try:
        user_id, session_id, jti = UUID(claims["sub"]), UUID(claims["sid"]), UUID(claims["jti"])
    except (KeyError, ValueError):
        raise Problem(401, "UNAUTHORIZED", "Invalid access token")
    row = conn.execute(
        "SELECT u.id,u.email,u.role,u.active,s.access_jti,s.revoked_at,s.expires_at "
        "FROM users u JOIN auth_sessions s ON s.user_id=u.id WHERE u.id=%s AND s.id=%s",
        (user_id, session_id),
    ).fetchone()
    if not row or not row["active"] or row["role"] != "investigator" or row["revoked_at"] or row["expires_at"] <= utcnow() or row["access_jti"] != jti:
        raise Problem(401, "UNAUTHORIZED", "Session is no longer active")
    return {"id": user_id, "email": row["email"], "role": row["role"], "session_id": session_id}
