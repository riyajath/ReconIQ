"""
Pydantic models for the OSINT dashboard.

Every source result is normalized into :class:`SourceResult` before reaching
the frontend — this keeps templates source-agnostic and makes adding new
sources trivial.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class SourceResult(BaseModel):
    """Normalized result from a single OSINT source."""

    source: str  # e.g. "virustotal", "shodan", "crtsh"
    status: Literal["ok", "error", "not_found", "cached"]
    data: dict  # normalized key-value payload
    fetched_at: datetime
    cached: bool


class SearchRequest(BaseModel):
    indicator: str


class SearchResponse(BaseModel):
    indicator: str
    indicator_type: str
    results: list[SourceResult]
