"""FastAPI application entrypoint for AgentVaultX."""

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded

from app.config import get_settings
from app.routes import (
    agents_router,
    approvals_router,
    audit_logs_router,
    auth_router,
    dashboard_router,
    databases_router,
    health_router,
    policies_router,
    queries_router,
    sandbox_router,
)
from app.security.rate_limit import limiter

logger = logging.getLogger("agentvaultx")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Manage application startup and shutdown lifecycle."""
    yield


def create_app() -> FastAPI:
    """Create and configure the AgentVaultX FastAPI instance."""
    settings = get_settings()
    if settings.DEV_AUTO_LOGIN and settings.APP_ENV.strip() != "development":
        raise RuntimeError(
            "Application refuses to start when DEV_AUTO_LOGIN=true while "
            "APP_ENV is not 'development'."
        )

    application = FastAPI(
        title=settings.APP_NAME,
        description="Secure database access control and audit framework for AI agents.",
        version="0.2.0",
        lifespan=lifespan,
    )

    application.state.limiter = limiter

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @application.exception_handler(RateLimitExceeded)
    async def rate_limit_exception_handler(
        _request: Request, _exc: RateLimitExceeded
    ) -> JSONResponse:
        """Return safe 429 response without internal limiter details."""
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests. Please try again later."},
        )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        """Return clean 422 message without echoing raw secret inputs or stack traces."""
        return JSONResponse(
            status_code=422,
            content={"detail": "Invalid request payload."},
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        """Catch unhandled exceptions without leaking stack traces or credentials."""
        logger.error("Unhandled server error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error."},
        )

    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(agents_router)
    application.include_router(databases_router)
    application.include_router(policies_router)
    application.include_router(queries_router)
    application.include_router(approvals_router)
    application.include_router(audit_logs_router)
    application.include_router(sandbox_router)
    application.include_router(dashboard_router)
    return application


app = create_app()
