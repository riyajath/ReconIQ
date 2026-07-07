"""
crt.sh — Certificate Transparency log search.

Endpoint: https://crt.sh/?q={domain}&output=json
No API key required. Free, no auth.
Cache TTL: 24 hours (slow-changing data).
"""

from datetime import datetime, timezone

import httpx

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "crtsh"
TIMEOUT = 10


async def fetch(indicator: str) -> SourceResult:
    """Query crt.sh for certificate transparency records for *indicator* (domain)."""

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
    url = "https://crt.sh/"
    params = {"q": indicator, "output": "json"}

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        resp = await client.get(url, params=params)

    if resp.status_code == 404:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": "No certificates found"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    resp.raise_for_status()
    raw = resp.json()

    if not raw:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": "No certificates found"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    # Deduplicate by common_name and collapse into a summary
    seen = set()
    unique_certs = []
    for entry in raw:
        cn = entry.get("common_name", "")
        if cn not in seen:
            seen.add(cn)
            unique_certs.append({
                "common_name": cn,
                "issuer": entry.get("issuer_name", ""),
                "not_before": entry.get("not_before", ""),
                "not_after": entry.get("not_after", ""),
                "serial": entry.get("serial_number", ""),
            })

    data = {
        "total_certificates": len(raw),
        "unique_common_names": len(unique_certs),
        "certificates": unique_certs[:50],  # cap to avoid huge payloads
    }

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
