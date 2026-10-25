"""Idempotently seed the default investigator user for GARUD-AI."""
from __future__ import annotations

import sys
from uuid import uuid4

def seed_user(email: str = "vishveshpaturkar2006@gmail.com", password: str = "Password123!"):
    try:
        from api.app.auth.security import hash_password
        from api.app.db import connection, utcnow
    except ImportError:
        print("[!] Error: api modules not found in Python path.")
        return False

    with connection() as conn:
        row = conn.execute("SELECT id FROM users WHERE email = %s", (email.strip().lower(),)).fetchone()
        if not row:
            hashed = hash_password(password)
            now = utcnow()
            user_id = uuid4()
            conn.execute(
                "INSERT INTO users (id, email, password_hash, role, active, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'investigator', true, %s, %s)",
                (user_id, email.strip().lower(), hashed, now, now),
            )
            print(f"[+] Default investigator account '{email}' seeded successfully.")
        else:
            print(f"[*] Investigator account '{email}' is already present.")
    return True


if __name__ == "__main__":
    seed_user()

