from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class Problem(Exception):
    def __init__(self, status: int, code: str, message: str, *, retryable: bool = False, details: dict | None = None):
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable
        self.details = details or {}


def response(request: Request, problem: Problem) -> JSONResponse:
    return JSONResponse(
        status_code=problem.status, media_type="application/problem+json",
        content={"type": "about:blank", "title": problem.message, "status": problem.status,
                 "code": problem.code, "message": problem.message,
                 "trace_id": request.state.trace_id, "retryable": problem.retryable,
                 "details": problem.details},
    )


async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    return response(request, Problem(422, "INVALID_SCHEMA", "Invalid request", details={"fields": ["/".join(map(str, item["loc"])) for item in exc.errors()]}))
