import base64
import os
from dataclasses import dataclass


def required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value or value.startswith("replace-"):
        raise RuntimeError(f"{name} must be configured")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str
    jwt_key: str
    artifact_key: bytes
    minio_endpoint: str
    minio_access_key: str
    minio_secret_key: str
    minio_bucket: str
    max_apk_bytes: int


def settings() -> Settings:
    key = base64.b64decode(required("ARTIFACT_ENCRYPTION_KEY"), validate=True)
    if len(key) != 32 or len(required("JWT_SIGNING_KEY")) < 32:
        raise RuntimeError("Encryption and signing keys must be at least 256 bits")
    return Settings(
        database_url=required("DATABASE_URL"), redis_url=required("REDIS_URL"),
        jwt_key=required("JWT_SIGNING_KEY"), artifact_key=key,
        minio_endpoint=os.environ.get("MINIO_ENDPOINT", "minio:9000"),
        minio_access_key=required("MINIO_APP_ACCESS_KEY"),
        minio_secret_key=required("MINIO_APP_SECRET_KEY"),
        minio_bucket=os.environ.get("MINIO_BUCKET", "garud-quarantine"),
        max_apk_bytes=int(os.environ.get("MAX_APK_BYTES", "26214400")),
    )
