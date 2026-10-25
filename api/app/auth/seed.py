"""Idempotently seed the default investigator user for GARUD-AI."""
from __future__ import annotations

import sys
from uuid import uuid4


def main():
    email = "vishveshpaturkar2006@gmail.com"
    password = "Password123!"

    if len(sys.argv) > 1:
        email = sys.argv[1].strip().lower()
    if len(sys.argv) > 2:
        password = sys.argv[2]

    try:
        from api.app.auth.security import hash_password
        from api.app.db import connection, utcnow

        with connection() as conn:
            row = conn.execute("SELECT id FROM users WHERE email = %s", (email,)).fetchone()
            if not row:
                hashed = hash_password(password)
                now = utcnow()
                user_id = uuid4()
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, role, active, created_at, updated_at) "
                    "VALUES (%s, %s, %s, 'investigator', true, %s, %s)",
                    (user_id, email, hashed, now, now),
                )
                print(f"[+] Default investigator '{email}' successfully seeded.")
            else:
                print(f"[*] Investigator '{email}' is already initialized.")
    except Exception as e:
        print(f"[!] Warning: Unable to seed user: {e}")


if __name__ == "__main__":
    main()

