"""
WHOIS lookup — domain registration data.

Uses the ``python-whois`` library (sync) wrapped in
``asyncio.to_thread`` to avoid blocking the event loop.

No API key required.
Cache TTL: 24 hours (slow-changing data — handled by cache module's SLOW_SOURCES).
"""

import asyncio
from datetime import datetime, timezone

import whois  # python-whois

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "whois"


def _do_whois(domain: str) -> dict:
    """Run the blocking whois lookup (called inside a thread)."""
    w = whois.whois(domain)

    def _first(val):
        """If val is a list, return the first element; else return val as-is."""
        if isinstance(val, list):
            return val[0] if val else None
        return val

    def _fmt_date(val):
        """Format a date or list-of-dates to ISO string."""
        d = _first(val)
        if d is None:
            return "N/A"
        if isinstance(d, datetime):
            return d.isoformat()
        return str(d)

    return {
        "domain_name": _first(w.domain_name) or domain,
        "registrar": w.registrar or "N/A",
        "creation_date": _fmt_date(w.creation_date),
        "expiration_date": _fmt_date(w.expiration_date),
        "updated_date": _fmt_date(w.updated_date),
        "name_servers": w.name_servers or [],
        "status": w.status if isinstance(w.status, list) else ([w.status] if w.status else []),
        "registrant_country": w.get("country", "N/A") if hasattr(w, "get") else "N/A",
        "dnssec": w.dnssec or "N/A",
    }


async def fetch(indicator: str) -> SourceResult:
    """Run a WHOIS lookup for *indicator* (domain) without blocking the loop."""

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

    # --- sync lib → thread ---
    try:
        data = await asyncio.to_thread(_do_whois, indicator)
    except whois.parser.PywhoisError:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": "Domain not found in WHOIS"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )
    except Exception as exc:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": str(exc)},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
