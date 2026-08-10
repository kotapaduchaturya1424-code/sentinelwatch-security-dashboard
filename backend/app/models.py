from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field

class SecurityEvent(BaseModel):
    timestamp: datetime
    ip: str
    event_type: Literal["login", "request", "auth", "system"] = "request"
    status: int = Field(ge=100, le=599)
    username: str | None = None
    path: str = "/"
    user_agent: str | None = None

class Alert(BaseModel):
    id: str
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    confidence: int = Field(ge=0, le=100)
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    description: str
    recommendation: str
