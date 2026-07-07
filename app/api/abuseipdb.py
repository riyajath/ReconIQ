"""
AbuseIPDB — IP abuse/reputation check.

Endpoint: https://api.abuseipdb.com/api/v2/check
Requires: ABUSEIPDB_API_KEY (free tier: 1000 checks/day).
"""

import os
from datetime import datetime, timezone

import httpx

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "abuseipdb"
TIMEOUT = 10


async def fetch(indicator: str) -> SourceResult:
    """Query AbuseIPDB for abuse reports on *indicator* (IP address)."""

    # --- cache first ---
    cached = await get_cached(indicator, SOURCE)
    if cached is not None:
        return SourceResult(
            source=SOURCE,
            status="cached",
            data=cached,
            fetched_at=datetime.now(timezone.utc),
            cached=True,
        )

    # --- key check ---
    api_key = os.getenv("ABUSEIPDB_API_KEY", "")
    if not api_key:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "ABUSEIPDB_API_KEY not configured"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    # --- live fetch ---
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": indicator, "maxAgeInDays": "90", "verbose": ""}

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        resp = await client.get(url, headers=headers, params=params)

    if resp.status_code == 404:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": "IP not found in AbuseIPDB"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    if resp.status_code == 429:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "Daily rate limit exceeded (1000/day)"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    resp.raise_for_status()
    raw = resp.json()

    report = raw.get("data", {})

    data = {
        "ip_address": report.get("ipAddress", indicator),
        "is_public": report.get("isPublic", None),
        "abuse_confidence_score": report.get("abuseConfidenceScore", 0),
        "country_code": report.get("countryCode", "N/A"),
        "isp": report.get("isp", "N/A"),
        "domain": report.get("domain", "N/A"),
        "usage_type": report.get("usageType", "N/A"),
        "total_reports": report.get("totalReports", 0),
        "num_distinct_users": report.get("numDistinctUsers", 0),
        "last_reported_at": report.get("lastReportedAt", "Never"),
        "is_whitelisted": report.get("isWhitelisted", None),
    }

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
