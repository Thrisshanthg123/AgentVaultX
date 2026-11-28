"""API route modules for AgentVaultX."""

from app.routes.auth import router as auth_router
from app.routes.databases import router as databases_router
from app.routes.health import router as health_router
from app.routes.policies import router as policies_router

__all__ = ["auth_router", "databases_router", "health_router", "policies_router"]
