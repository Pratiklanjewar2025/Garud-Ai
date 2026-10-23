from uuid import uuid4

import logging

from fastapi import FastAPI, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis import Redis

from api.app.auth.routes import router as auth_router
from api.app.campaigns.routes import router as campaigns_router
from api.app.comparison.routes import router as comparison_router
from api.app.forensics.routes import router as forensics_router
from api.app.threat_intel.routes import router as threat_intel_router
from api.app.db import connection
from api.app.digital_twin.routes import router as digital_twin_router
from api.app.dna.routes import router as dna_router
from api.app.ai_investigation.routes import router as ai_investigation_router
from api.app.intelligence.routes import router as intelligence_router
from api.app.errors import Problem, response, validation_error
from api.app.investigations.routes import router as investigations_router
from api.app.runtime.routes import router as runtime_router
from api.app.config import settings
from api.app.storage.objects import client

app = FastAPI(title="GARUD-AI API", version="1.0.0")
app.include_router(auth_router)
app.include_router(investigations_router)
app.include_router(runtime_router)
app.include_router(digital_twin_router)
app.include_router(intelligence_router)
app.include_router(dna_router)
app.include_router(ai_investigation_router)
app.include_router(campaigns_router)
app.include_router(comparison_router)
app.include_router(forensics_router)
app.include_router(threat_intel_router)


@app.middleware("http")
async def trace(request: Request, call_next):
    request.state.trace_id = request.headers.get("X-Request-ID", "")[:128] or str(uuid4())
    reply = await call_next(request)
    reply.headers["X-Request-ID"] = request.state.trace_id
    reply.headers["X-Content-Type-Options"] = "nosniff"
    reply.headers["Cache-Control"] = "no-store"
    return reply


@app.exception_handler(Problem)
async def problem_handler(request: Request, exc: Problem):
    return response(request, exc)


@app.exception_handler(RequestValidationError)
async def invalid_handler(request: Request, exc: RequestValidationError):
    return await validation_error(request, exc)


@app.exception_handler(HTTPException)
async def http_handler(request: Request, exc: HTTPException):
    return response(request, Problem(exc.status_code, "HTTP_ERROR", str(exc.detail)))


@app.exception_handler(Exception)
async def unexpected_handler(request: Request, exc: Exception):
    logging.exception("Unhandled request error: %s", request.state.trace_id)
    return response(request, Problem(500, "INTERNAL_ERROR", "Internal server error"))


@app.get("/health")
def health(request: Request):
    return {"data": {"status": "ok"}, "meta": {"trace_id": request.state.trace_id}}


@app.get("/ready")
def ready(request: Request):
    try:
        with connection() as conn:
            conn.execute("SELECT 1")
        Redis.from_url(settings().redis_url).ping()
        if not client().bucket_exists(settings().minio_bucket):
            raise RuntimeError("bucket missing")
    except Exception:
        raise Problem(503, "NOT_READY", "Dependencies unavailable", retryable=True)
    return {"data": {"status": "ready"}, "meta": {"trace_id": request.state.trace_id}}
