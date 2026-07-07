"""
Shodan InternetDB — free IP enrichment (no API key).

Endpoint: https://internetdb.shodan.io/{ip}
Returns: ports, hostnames, CPEs, vulns, tags.
No auth required. Fully free.
"""

from datetime import datetime, timezone

import httpx

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "shodan"
TIMEOUT = 10


async def fetch(indicator: str) -> SourceResult:
    """Query Shodan InternetDB for *indicator* (IP address)."""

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

    # --- live fetch ---
    url = f"https://internetdb.shodan.io/{indicator}"

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        resp = await client.get(url)

    if resp.status_code == 404:
        data = {"message": "No information available for this IP"}
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data=data,
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    resp.raise_for_status()
    raw = resp.json()

    data = {
        "ip": raw.get("ip", indicator),
        "ports": raw.get("ports", []),
        "hostnames": raw.get("hostnames", []),
        "cpes": raw.get("cpes", []),
        "vulns": raw.get("vulns", []),
        "tags": raw.get("tags", []),
    }

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
