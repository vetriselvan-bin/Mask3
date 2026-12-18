from fastapi import APIRouter

from app.api import audit_logs, auth, connections, health, policies, query, risk, risk_monitoring, risk_policies, scans

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(connections.router)
api_router.include_router(scans.router)
api_router.include_router(policies.router)
api_router.include_router(query.router)
api_router.include_router(audit_logs.router)
api_router.include_router(risk.router)
api_router.include_router(risk_monitoring.router)
api_router.include_router(risk_policies.router)
# Later phases register their routers here (connections, scanner, query, policies, audit, ...).

