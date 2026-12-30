"""FastAPI application factory."""
from __future__ import annotations

import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.api.router import api_router
from app.core.config import get_settings
from app.core.errors import install_error_handlers
from app.core.logging import configure_logging, log_event, request_id_ctx
import logging

configure_logging()
logger = logging.getLogger("esa.api")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        token = request_id_ctx.set(request_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            request_id_ctx.reset(token)
        duration_ms = round((time.perf_counter() - started) * 1000, 1)
        response.headers["x-request-id"] = request_id
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        response.headers["referrer-policy"] = "no-referrer"
        log_event(
            logger,
            "request",
            method=request.method,
            path=request.url.path,
            status=response.status_code,
            duration_ms=duration_ms,
        )
        return response

    install_error_handlers(app)
    app.include_router(api_router)

    if settings.worker_enabled:
        from app.workers.queue import InProcessWorker

        worker = InProcessWorker(poll_seconds=settings.worker_poll_seconds)

        @app.on_event("startup")
        def _start_worker() -> None:
            worker.start()

        @app.on_event("shutdown")
        def _stop_worker() -> None:
            worker.stop()

    @app.get("/", include_in_schema=False)
    def root():
        return JSONResponse(
            {
                "name": settings.app_name,
                "version": __version__,
                "docs": "/api/docs",
                "health": "/api/v1/health",
            }
        )

    return app


app = create_app()
