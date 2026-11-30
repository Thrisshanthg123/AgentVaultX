"""API route modules for AgentVaultX."""

from app.routes.agents import router as agents_router
from app.routes.approvals import router as approvals_router
from app.routes.audit_logs import router as audit_logs_router
from app.routes.auth import router as auth_router
from app.routes.dashboard import router as dashboard_router
from app.routes.databases import router as databases_router
from app.routes.health import router as health_router
from app.routes.policies import router as policies_router
from app.routes.queries import router as queries_router
from app.routes.sandbox import router as sandbox_router

__all__ = [
    "agents_router",
    "approvals_router",
    "audit_logs_router",
    "auth_router",
    "dashboard_router",
    "databases_router",
    "health_router",
    "policies_router",
    "queries_router",
    "sandbox_router",
]
