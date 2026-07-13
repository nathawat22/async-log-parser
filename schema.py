from datetime import datetime
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator

class GeoData(BaseModel):
    country_iso_code: Optional[str] = None
    city_name: Optional[str] = None

class ThreatIntel(BaseModel):
    is_malicious: bool = False
    reputation_score: int = Field(default=0, ge=0, le=100)

class RelatedIPs(BaseModel):
    ip: IPvAnyAddress

class SecurityEvent(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    event_dataset: str = Field(..., alias="event.dataset")
    source_ip: IPvAnyAddress = Field(..., alias="source.ip")
    message: str
    geo: Optional[GeoData] = None
    threat: Optional[ThreatIntel] = None

    class Config:
        populate_by_name = True

    @field_validator('timestamp', mode='before')
    def parse_timestamp(cls, v):
        if isinstance(v, str):
            # Formats like "2026-07-12T19:00:00Z" or similar
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v
