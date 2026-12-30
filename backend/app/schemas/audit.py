from __future__ import annotations

from datetime import datetime
from typing import Any

from app.schemas.common import ORMModel


class AuditOut(ORMModel):
    id: str
    actor_email: str
    action: str
    target_type: str
    target_id: str
    outcome: str
    ip_address: str | None
    detail: dict[str, Any]
    created_at: datetime
