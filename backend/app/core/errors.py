"""Typed application errors and the JSON error envelope."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

ERROR_CODES = {
    "unauthorized_target": "Target is not covered by an active authorization",
    "expired_authorization": "The authorization for this target has expired",
    "invalid_scope": "Target is outside the authorized scope",
    "redirect_outside_scope": "Target redirects outside the authorized scope",
    "forbidden_network": "Target resolves to a private, loopback or reserved address",
    "duplicate_finding": "Finding already exists for this project",
    "invalid_api_input": "Request payload failed validation",
    "database_failure": "Database operation failed",
    "scanner_failure": "Scanner backend failed",
    "report_generation_failure": "Report generation failed",
    "not_found": "Resource not found",
    "conflict": "Resource conflict",
    "forbidden": "Not permitted",
    "unauthenticated": "Authentication required",
}


class AppError(Exception):
    status_code = 400

    def __init__(self, code: str, message: str | None = None, detail: dict | None = None):
        self.code = code
        self.message = message or ERROR_CODES.get(code, code)
        self.detail = detail or {}
        super().__init__(self.message)

    def to_response(self) -> JSONResponse:
        return JSONResponse(
            status_code=self.status_code,
            content={"error": {"code": self.code, "message": self.message, "detail": self.detail}},
        )


class UnauthorizedTarget(AppError):
    status_code = 403
    code = "unauthorized_target"

    def __init__(self, detail: dict | None = None, message: str | None = None):
        super().__init__(self.code, message, detail)


class ExpiredAuthorization(AppError):
    status_code = 403
    code = "expired_authorization"

    def __init__(self, detail: dict | None = None, message: str | None = None):
        super().__init__(self.code, message, detail)


class InvalidScope(AppError):
    status_code = 403
    code = "invalid_scope"

    def __init__(self, detail: dict | None = None, message: str | None = None):
        super().__init__(self.code, message, detail)


class ForbiddenNetwork(AppError):
    status_code = 403
    code = "forbidden_network"

    def __init__(self, detail: dict | None = None, message: str | None = None):
        super().__init__(self.code, message, detail)


class NotFound(AppError):
    status_code = 404
    code = "not_found"

    def __init__(self, message: str | None = None, detail: dict | None = None):
        super().__init__(self.code, message, detail)


class Conflict(AppError):
    status_code = 409
    code = "conflict"

    def __init__(self, message: str | None = None, detail: dict | None = None):
        super().__init__(self.code, message, detail)


class Forbidden(AppError):
    status_code = 403
    code = "forbidden"

    def __init__(self, message: str | None = None, detail: dict | None = None):
        super().__init__(self.code, message, detail)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError):
        return exc.to_response()

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "invalid_api_input",
                    "message": ERROR_CODES["invalid_api_input"],
                    "detail": {"errors": jsonable_encoder(exc.errors(), custom_encoder={Exception: str})},
                }
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException):
        code = {401: "unauthenticated", 403: "forbidden", 404: "not_found"}.get(exc.status_code, "invalid_api_input")
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": code, "message": str(exc.detail), "detail": {}}},
        )

    @app.exception_handler(SQLAlchemyError)
    async def _db(_: Request, exc: SQLAlchemyError):
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "database_failure",
                    "message": ERROR_CODES["database_failure"],
                    "detail": {"type": type(exc).__name__},
                }
            },
        )
