"""
LeakCheck.io — email breach/leak lookup.

Endpoint: https://leakcheck.io/api/v2/query/{email}
Requires: LEAKCHECK_API_KEY (free tier — limited lookups).

Used as an alternative to HaveIBeenPwned (now paid-only).
"""

import os
from datetime import datetime, timezone

import httpx

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "leakcheck"
TIMEOUT = 10


async def fetch(indicator: str) -> SourceResult:
    """Query LeakCheck for breach data on *indicator* (email address)."""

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
    api_key = os.getenv("LEAKCHECK_API_KEY", "")
    if not api_key:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "LEAKCHECK_API_KEY not configured"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    # --- live fetch ---
    url = f"https://leakcheck.io/api/v2/query/{indicator}"
    headers = {"X-API-Key": api_key, "Accept": "application/json"}

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        resp = await client.get(url, headers=headers)

    if resp.status_code == 404:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": "No breaches found for this email"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    if resp.status_code == 429:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "Rate limit exceeded"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    if resp.status_code == 401:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "Invalid API key"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    resp.raise_for_status()
    raw = resp.json()

    # LeakCheck returns { "success": true, "found": N, "result": [...] }
    found = raw.get("found", 0)
    results = raw.get("result", [])

    breaches = []
    for entry in results[:30]:
        breaches.append({
            "source": entry.get("source", {}).get("name", "Unknown"),
            "breach_date": entry.get("source", {}).get("breach_date", "N/A"),
            "fields": entry.get("fields", []),
        })

    data = {
        "total_breaches": found,
        "breaches": breaches,
    }

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
