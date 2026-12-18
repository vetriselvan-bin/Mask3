"""Global exception handling. Responses never include stack traces, SQL or data values."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("maskx.errors")


class MaskxError(Exception):
    """Base class for expected application errors."""

    status_code = 400
    code = "maskx_error"
    headers: dict[str, str] | None = None  # e.g. WWW-Authenticate on 401

    def __init__(self, message: str = "Request could not be completed."):
        super().__init__(message)
        self.message = message


def _body(code: str, message: str, request: Request, details: object | None = None) -> dict:
    body: dict = {
        "error": {"code": code, "message": message, "request_id": getattr(request.state, "request_id", None)}
    }
    if details is not None:
        body["error"]["details"] = details
    return body


def error_response(
    request: Request, status_code: int, code: str, message: str, details: object | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """The one JSON error envelope, for feature-specific handlers that need a status other than the class default."""
    return JSONResponse(status_code=status_code, content=_body(code, message, request, details), headers=headers)


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(MaskxError)
    async def _maskx(request: Request, exc: MaskxError):
        return JSONResponse(
            status_code=exc.status_code, content=_body(exc.code, exc.message, request), headers=exc.headers
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content=_body("http_error", str(exc.detail), request),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        # only location + message; the submitted input value is deliberately dropped (may be PII)
        details = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "")} for e in exc.errors()]
        return JSONResponse(status_code=422, content=_body("validation_error", "Invalid request.", request, details))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        # log type only (the message could embed connection strings or values)
        logger.error("Unhandled %s on %s %s", type(exc).__name__, request.method, request.url.path)
        return JSONResponse(status_code=500, content=_body("internal_error", "Internal server error.", request))
