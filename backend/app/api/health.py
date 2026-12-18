from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.health import DatabaseConfigStatus, HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Liveness check. Reports whether databases are *configured*; it never connects to them."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc),
        databases={
            "metadata_sqlite": DatabaseConfigStatus(configured=True),
            "target_sqlite": DatabaseConfigStatus(configured=True),
            "target_postgresql": DatabaseConfigStatus(configured=bool(settings.pg_password.get_secret_value())),
        },
    )
