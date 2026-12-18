"""MASKX FastAPI application entry point."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.policies import register_policy_error_handlers
from app.api.risk_policies import register_risk_policy_error_handlers
from app.api.router import api_router
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.middleware.request_context import RequestContextMiddleware

logger = logging.getLogger("maskx")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level, settings.secrets_to_redact)

    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.add_middleware(RequestContextMiddleware)
    register_exception_handlers(app)
    register_policy_error_handlers(app)
    register_risk_policy_error_handlers(app)
    app.include_router(api_router)

    # NOTE: no database is touched at startup (Phase 1).
    logger.info("%s %s started (env=%s)", settings.app_name, settings.app_version, settings.app_env)
    return app


app = create_app()

