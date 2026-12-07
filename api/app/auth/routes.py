from datetime import timedelta
from uuid import uuid4

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, EmailStr, Field

from api.app.auth.security import (REFRESH_DAYS, client_ip, current_user,
                                   new_access_token, new_refresh_token, rate_limit,
                                   token_hash, verify_password)
from api.app.db import audit, get_db, utcnow
from api.app.errors import Problem

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class Login(BaseModel):
    email: EmailStr
    password: str


class Refresh(BaseModel):
    refresh_token: str = Field(min_length=40)


def envelope(request: Request, data: dict):
    return {"data": data, "meta": {"trace_id": request.state.trace_id}}


@router.post("/login")
def login(body: Login, request: Request, conn=Depends(get_db)):
    # Both address and account are bounded; failed attempts are never disclosed.
    rate_limit(f"login:ip:{client_ip(request)}", 20, 300)
    rate_limit(f"login:email:{body.email.lower()}", 10, 300)
    user = conn.execute("SELECT id,email,password_hash,active FROM users WHERE email=%s", (body.email.lower(),)).fetchone()
    if not user or not verify_password(user["password_hash"], body.password) or not user["active"]:
        raise Problem(401, "INVALID_CREDENTIALS", "Invalid credentials")
    now, session_id, refresh = utcnow(), uuid4(), new_refresh_token()
    access, jti = new_access_token(user["id"], session_id)
    conn.execute("INSERT INTO auth_sessions (id,user_id,refresh_hash,access_jti,created_at,expires_at,last_used_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                 (session_id, user["id"], token_hash(refresh), jti, now, now + timedelta(days=REFRESH_DAYS), now))
    audit(conn, user["id"], None, "auth.login", "auth_session", session_id)
    conn.commit()
    return envelope(request, {"access_token": access, "refresh_token": refresh, "token_type": "bearer", "expires_in": 900,
                              "user": {"id": str(user["id"]), "email": user["email"], "role": "investigator"}})


@router.post("/refresh")
def refresh(body: Refresh, request: Request, conn=Depends(get_db)):
    rate_limit(f"refresh:ip:{client_ip(request)}", 30, 300)
    row = conn.execute("SELECT s.id,s.user_id,s.expires_at,s.revoked_at,u.active FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.refresh_hash=%s FOR UPDATE",
                       (token_hash(body.refresh_token),)).fetchone()
    if not row or row["revoked_at"] or row["expires_at"] <= utcnow() or not row["active"]:
        raise Problem(401, "UNAUTHORIZED", "Invalid refresh token")
    new_refresh = new_refresh_token()
    access, jti = new_access_token(row["user_id"], row["id"])
    conn.execute("UPDATE auth_sessions SET refresh_hash=%s,access_jti=%s,last_used_at=%s WHERE id=%s",
                 (token_hash(new_refresh), jti, utcnow(), row["id"]))
    audit(conn, row["user_id"], None, "auth.refresh", "auth_session", row["id"])
    conn.commit()
    return envelope(request, {"access_token": access, "refresh_token": new_refresh, "token_type": "bearer", "expires_in": 900})


@router.post("/logout")
def logout(request: Request, user=Depends(current_user), conn=Depends(get_db)):
    conn.execute("UPDATE auth_sessions SET revoked_at=%s WHERE id=%s", (utcnow(), user["session_id"]))
    audit(conn, user["id"], None, "auth.logout", "auth_session", user["session_id"])
    conn.commit()
    return envelope(request, {"revoked": True})


@router.get("/me")
def me(request: Request, user=Depends(current_user)):
    return envelope(request, {"id": str(user["id"]), "email": user["email"], "role": user["role"]})
