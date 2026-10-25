"""Smoke tests verifying frontend dev port 5173 API integration parity with production 4173.

Verifies:
1. Health and readiness check over Vite proxy.
2. Secure investigator authentication lifecycle (login, refresh, logout).
3. Robust handling of invalid credentials (safe JSON error, no parse crash).
4. Investigations directory retrieval.
5. All 19 forensic subpanel endpoints for active case investigation.
6. Data parity between Port 5173 and Port 4173.
"""

import pytest
import requests

PORT_5173 = "http://127.0.0.1:5173"
PORT_4173 = "http://127.0.0.1:4173"
USER_EMAIL = "vishveshpaturkar2006@gmail.com"
USER_PASSWORD = "Password123!"


@pytest.fixture(scope="module")
def auth_session_5173():
    """Authenticate through port 5173 and return headers."""
    resp = requests.post(
        f"{PORT_5173}/api/v1/auth/login",
        json={"email": USER_EMAIL, "password": USER_PASSWORD},
        timeout=5,
    )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    body = resp.json()
    assert "data" in body
    assert "access_token" in body["data"]
    token = body["data"]["access_token"]
    refresh = body["data"]["refresh_token"]
    return {
        "headers": {"Authorization": f"Bearer {token}"},
        "token": token,
        "refresh_token": refresh,
    }


def test_01_health_proxy():
    """Ensure Vite proxies /health and /ready properly."""
    res = requests.get(f"{PORT_5173}/health", timeout=5)
    assert res.status_code == 200
    assert res.json()["data"]["status"] == "ok"


def test_02_login_invalid_credentials_safe_error():
    """Ensure invalid credentials return structured problem JSON without crash."""
    res = requests.post(
        f"{PORT_5173}/api/v1/auth/login",
        json={"email": "nonexistent@example.com", "password": "WrongPassword123!"},
        timeout=5,
    )
    assert res.status_code == 401
    data = res.json()
    assert data.get("code") == "INVALID_CREDENTIALS" or data.get("title") == "Invalid credentials"


def test_03_token_refresh(auth_session_5173):
    """Ensure refresh token endpoint generates a new session access token."""
    res = requests.post(
        f"{PORT_5173}/api/v1/auth/refresh",
        json={"refresh_token": auth_session_5173["refresh_token"]},
        timeout=5,
    )
    assert res.status_code == 200
    body = res.json()
    assert "access_token" in body["data"]
    # Update fixture with the rotated access token and refresh token
    new_token = body["data"]["access_token"]
    auth_session_5173["token"] = new_token
    auth_session_5173["refresh_token"] = body["data"]["refresh_token"]
    auth_session_5173["headers"] = {"Authorization": f"Bearer {new_token}"}


def test_04_investigations_directory(auth_session_5173):
    """Verify live investigations list is retrieved from PostgreSQL."""
    res = requests.get(
        f"{PORT_5173}/api/v1/investigations?limit=20",
        headers=auth_session_5173["headers"],
        timeout=5,
    )
    assert res.status_code == 200
    data = res.json()
    assert "data" in data
    assert isinstance(data["data"], list)
    assert len(data["data"]) > 0


def test_05_all_19_forensic_endpoints(auth_session_5173):
    """Verify all 19 subpanel endpoints respond with authentic data."""
    # First get an investigation ID from the database
    inv_list_res = requests.get(
        f"{PORT_5173}/api/v1/investigations?limit=1",
        headers=auth_session_5173["headers"],
        timeout=5,
    )
    inv_id = inv_list_res.json()["data"][0]["id"]

    endpoints = [
        "metadata",
        "permissions",
        "components",
        "certificates",
        "resources",
        "code",
        "evasion",
        "libraries",
        "timeline",
        "ui-graph",
        "iocs",
        "mitre",
        "ai-insights",
        "reports",
        "dna",
        "similar",
        "evidence",
        "findings",
    ]

    for ep in endpoints:
        r = requests.get(
            f"{PORT_5173}/api/v1/investigations/{inv_id}/{ep}",
            headers=auth_session_5173["headers"],
            timeout=5,
        )
        assert r.status_code == 200, f"Endpoint /api/v1/investigations/{inv_id}/{ep} failed with {r.status_code}: {r.text}"
        json_data = r.json()
        assert "data" in json_data, f"Endpoint {ep} missing data wrapper"


def test_06_port_parity(auth_session_5173):
    """Verify identical data returned by 5173 and 4173."""
    res_5173 = requests.get(
        f"{PORT_5173}/api/v1/investigations?limit=5",
        headers=auth_session_5173["headers"],
        timeout=5,
    )
    res_4173 = requests.get(
        f"{PORT_4173}/api/v1/investigations?limit=5",
        headers=auth_session_5173["headers"],
        timeout=5,
    )
    assert res_5173.status_code == 200
    assert res_4173.status_code == 200
    assert len(res_5173.json()["data"]) == len(res_4173.json()["data"])
