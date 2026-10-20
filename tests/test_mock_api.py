import os

from fastapi.testclient import TestClient

from api.mock_app import app

client = TestClient(app)
CASE_ID = "10000000-0000-4000-8000-000000000003"


def test_health_is_public():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["data"]["mode"] == "synthetic-preview"


def test_protected_fixture_routes(monkeypatch):
    monkeypatch.setenv("MOCK_BEARER_TOKEN", "a-local-random-preview-token")
    for suffix in ("", "/findings", "/evidence"):
        path = f"/api/v1/investigations/{CASE_ID}{suffix}"
        denied = client.get(path)
        assert denied.status_code == 401
        assert denied.headers["content-type"].startswith("application/problem+json")
        assert denied.json()["code"] == "UNAUTHORIZED"
        ok = client.get(path, headers={"Authorization": "Bearer a-local-random-preview-token"})
        assert ok.status_code == 200
        assert "data" in ok.json() and "trace_id" in ok.json()["meta"]


def test_not_found_and_redacted_keys(monkeypatch):
    monkeypatch.setenv("MOCK_BEARER_TOKEN", "a-local-random-preview-token")
    headers = {"Authorization": "Bearer a-local-random-preview-token"}
    other = client.get("/api/v1/investigations/10000000-0000-4000-8000-000000000010", headers=headers)
    assert other.status_code == 404
    evidence = client.get(f"/api/v1/investigations/{CASE_ID}/evidence", headers=headers).json()["data"]
    assert "object_key" not in evidence[0]


def test_missing_preview_secret_is_unavailable(monkeypatch):
    monkeypatch.delenv("MOCK_BEARER_TOKEN", raising=False)
    response = client.get(f"/api/v1/investigations/{CASE_ID}")
    assert response.status_code == 503


def test_invalid_id_uses_problem_envelope(monkeypatch):
    monkeypatch.setenv("MOCK_BEARER_TOKEN", "a-local-random-preview-token")
    response = client.get("/api/v1/investigations/not-a-uuid", headers={"Authorization": "Bearer a-local-random-preview-token"})
    assert response.status_code == 422
    assert response.json()["code"] == "INVALID_SCHEMA"
