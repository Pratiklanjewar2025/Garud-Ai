"""Explicit operator action: python -m api.app.auth.bootstrap email --stdin-password."""
import argparse
import sys
from uuid import uuid4

from api.app.auth.security import hash_password
from api.app.db import connection, utcnow


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("email")
    parser.add_argument("--stdin-password", action="store_true", required=True)
    args = parser.parse_args()
    password = sys.stdin.readline().rstrip("\r\n")
    hashed = hash_password(password)
    now = utcnow()
    with connection() as conn:
        conn.execute(
            "INSERT INTO users (id,email,password_hash,role,active,created_at,updated_at) "
            "VALUES (%s,%s,%s,'investigator',true,%s,%s) "
            "ON CONFLICT (email) DO NOTHING",
            (uuid4(), args.email.strip().lower(), hashed, now, now),
        )
    print("Investigator ready")


if __name__ == "__main__":
    main()
