"""Admin-protected live telemetry and security event routes (/api/dashboard)."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas.dashboard import (
    DashboardActivityResponse,
    DashboardSecurityEventsResponse,
    DashboardStatsResponse,
)
from app.security.dependencies import require_admin
from app.services.dashboard_service import (
    build_dashboard_activity,
    build_dashboard_security_events,
    build_dashboard_stats,
)

router = APIRouter(
    prefix="/api/dashboard",
    tags=["Dashboard"],
    dependencies=[Depends(require_admin)],
)


def _pick_time_range(
    time_range: Optional[str],
    range_alias: Optional[str],
) -> Optional[str]:
    return time_range if time_range is not None else range_alias


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    time_range: Optional[str] = Query(default=None),
    range_alias: Optional[str] = Query(default=None, alias="range"),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DashboardStatsResponse:
    """Return real database aggregates (totals, allowed vs blocked, top agents, pending approvals, risk)."""
    return build_dashboard_stats(
        db,
        time_range=_pick_time_range(time_range, range_alias),
    )


@router.get("/activity", response_model=DashboardActivityResponse)
def get_dashboard_activity(
    time_range: Optional[str] = Query(default=None),
    range_alias: Optional[str] = Query(default=None, alias="range"),
    limit: int = Query(default=20, ge=1, le=100),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DashboardActivityResponse:
    """Return real time-series query buckets, top agents, and recent evaluated queries."""
    return build_dashboard_activity(
        db,
        time_range=_pick_time_range(time_range, range_alias),
        limit=limit,
    )


@router.get("/security-events", response_model=DashboardSecurityEventsResponse)
def get_dashboard_security_events(
    time_range: Optional[str] = Query(default=None),
    range_alias: Optional[str] = Query(default=None, alias="range"),
    limit: int = Query(default=25, ge=1, le=100),
    _admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DashboardSecurityEventsResponse:
    """Return real blocked, high/critical-risk, and security audit events within the time window."""
    return build_dashboard_security_events(
        db,
        time_range=_pick_time_range(time_range, range_alias),
        limit=limit,
    )
