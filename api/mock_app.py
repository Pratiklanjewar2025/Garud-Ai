"""Phase 0 read-only synthetic contract preview. Never mount real case data here."""

import hmac
import json
import os
from pathlib import Path
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
app = FastAPI(title="GARUD-AI Phase 0 Mock", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[os.environ.get("MOCK_CORS_ORIGIN", "http://localhost:4173")],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["Authorization", "X-Request-ID"],
)


def _error(status: int, code: str, message: str, trace_id: str) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        media_type="application/problem+json",
        content={"type": "about:blank", "title": message, "status": status,
                 "code": code, "message": message, "trace_id": trace_id,
                 "retryable": False, "details": {}},
    )


def require_preview_token(authorization: str | None = Header(default=None)) -> None:
    expected = os.environ.get("MOCK_BEARER_TOKEN", "")
    if not expected or expected == "replace-with-a-long-random-local-token":
        raise HTTPException(status_code=503, detail="Preview token is not configured")
    supplied = authorization.removeprefix("Bearer ") if authorization else ""
    if not authorization or not authorization.startswith("Bearer ") or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Preview token required")


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
    code = {401: "UNAUTHORIZED", 404: "NOT_FOUND", 503: "UNAVAILABLE"}.get(exc.status_code, "INVALID_REQUEST")
    return _error(exc.status_code, code, str(exc.detail), request.headers.get("X-Request-ID", "mock-request"))


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    return _error(422, "INVALID_SCHEMA", "Invalid request", request.headers.get("X-Request-ID", "mock-request"))


@app.get("/health")
def health() -> dict:
    return {"data": {"status": "ok", "mode": "synthetic-preview"}, "meta": {"trace_id": "health"}}


@app.get("/api/v1/investigations/{investigation_id}", dependencies=[Depends(require_preview_token)])
def investigation(investigation_id: UUID, request: Request) -> dict:
    data = json.loads((FIXTURES / "investigation.json").read_text(encoding="utf-8"))
    if str(investigation_id) != data["id"]:
        raise HTTPException(status_code=404, detail="Synthetic investigation not found")
    return {"data": data, "meta": {"trace_id": request.headers.get("X-Request-ID", "mock-request")}}


@app.get("/api/v1/investigations/{investigation_id}/findings", dependencies=[Depends(require_preview_token)])
def findings(investigation_id: UUID, request: Request) -> dict:
    expected = json.loads((FIXTURES / "investigation.json").read_text(encoding="utf-8"))["id"]
    if str(investigation_id) != expected:
        raise HTTPException(status_code=404, detail="Synthetic investigation not found")
    data = json.loads((FIXTURES / "findings.json").read_text(encoding="utf-8"))
    return {"data": data, "meta": {"trace_id": request.headers.get("X-Request-ID", "mock-request")}}


@app.get("/api/v1/investigations/{investigation_id}/evidence", dependencies=[Depends(require_preview_token)])
def evidence(investigation_id: UUID, request: Request) -> dict:
    expected = json.loads((FIXTURES / "investigation.json").read_text(encoding="utf-8"))["id"]
    if str(investigation_id) != expected:
        raise HTTPException(status_code=404, detail="Synthetic investigation not found")
    data = json.loads((FIXTURES / "evidence.json").read_text(encoding="utf-8"))
    # Object keys are internal storage locators; never expose them to a browser.
    for item in data:
        item.pop("object_key", None)
    return {"data": data, "meta": {"trace_id": request.headers.get("X-Request-ID", "mock-request")}}
