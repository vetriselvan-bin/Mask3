from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class DatabaseConfigStatus(BaseModel):
    configured: bool
    connectivity: Literal["not_tested"] = "not_tested"


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str
    environment: str
    timestamp: datetime
    databases: dict[str, DatabaseConfigStatus]
