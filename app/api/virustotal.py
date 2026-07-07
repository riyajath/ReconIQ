"""
VirusTotal — IP and Domain reputation lookups.

Endpoint (IP):     https://www.virustotal.com/api/v3/ip_addresses/{ip}
Endpoint (Domain): https://www.virustotal.com/api/v3/domains/{domain}

Requires: VIRUSTOTAL_API_KEY (free tier: 4 req/min, 500/day).
"""

import os
from datetime import datetime, timezone

import httpx

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "virustotal"
TIMEOUT = 10


async def fetch(indicator: str, indicator_type: str = "ip") -> SourceResult:
    """
    Query VirusTotal for *indicator*.

    *indicator_type* must be ``"ip"`` or ``"domain"``.
    """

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
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "VIRUSTOTAL_API_KEY not configured"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    # --- live fetch ---
    if indicator_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{indicator}"
    else:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"

    headers = {"x-apikey": api_key}

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        resp = await client.get(url, headers=headers)

    if resp.status_code == 404:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": "Indicator not found in VirusTotal"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    if resp.status_code == 429:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "Rate limit exceeded (4 req/min, 500/day)"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    resp.raise_for_status()
    raw = resp.json()

    attrs = raw.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    data = {
        "reputation": attrs.get("reputation", "N/A"),
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "country": attrs.get("country", "N/A"),
        "as_owner": attrs.get("as_owner", "N/A"),
        "network": attrs.get("network", "N/A"),
    }

    # Domain-specific fields
    if indicator_type == "domain":
        data["registrar"] = attrs.get("registrar", "N/A")
        data["creation_date"] = attrs.get("creation_date", "N/A")
        data["last_analysis_date"] = attrs.get("last_analysis_date", "N/A")
        # Remove IP-specific fields that don't apply
        data.pop("country", None)
        data.pop("as_owner", None)
        data.pop("network", None)

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
