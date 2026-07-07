"""
Central aggregator — the brain of the fan-out query engine.

Takes an indicator string, detects its type, selects the relevant source
modules, fires them concurrently via ``asyncio.gather``, and collects
results into a list of :class:`SourceResult` objects.

Failed sources appear as error cards — they never crash the whole query.
"""

import asyncio
from datetime import datetime, timezone

from app.core.indicator import detect_indicator_type, IndicatorType
from app.core.cache import record_search
from app.models.schemas import SourceResult

# Source modules
from app.api import crtsh, shodan, virustotal, abuseipdb, whois_lookup, leakcheck, sherlock_runner


async def aggregate(indicator: str) -> tuple[str, list[SourceResult]]:
    """
    Run all relevant OSINT sources for *indicator* concurrently.

    Returns ``(indicator_type_str, [SourceResult, ...])``.
    """
    indicator = indicator.strip()
    ind_type = detect_indicator_type(indicator)

    # Log the search
    await record_search(indicator, ind_type.value)

    tasks: list = []
    source_names: list[str] = []

    if ind_type == IndicatorType.IP:
        source_names.append("shodan")
        tasks.append(shodan.fetch(indicator))

        source_names.append("virustotal")
        tasks.append(virustotal.fetch(indicator, indicator_type="ip"))

        source_names.append("abuseipdb")
        tasks.append(abuseipdb.fetch(indicator))

    elif ind_type == IndicatorType.DOMAIN:
        source_names.append("crtsh")
        tasks.append(crtsh.fetch(indicator))

        source_names.append("virustotal")
        tasks.append(virustotal.fetch(indicator, indicator_type="domain"))

        source_names.append("whois")
        tasks.append(whois_lookup.fetch(indicator))

    elif ind_type == IndicatorType.EMAIL:
        source_names.append("leakcheck")
        tasks.append(leakcheck.fetch(indicator))

    elif ind_type == IndicatorType.USERNAME:
        source_names.append("sherlock")
        tasks.append(sherlock_runner.fetch(indicator))

    if not tasks:
        return ind_type.value, []

    # Fan out — exceptions are returned, not raised
    results_raw = await asyncio.gather(*tasks, return_exceptions=True)

    results: list[SourceResult] = []
    for name, result in zip(source_names, results_raw):
        if isinstance(result, SourceResult):
            results.append(result)
        elif isinstance(result, Exception):
            results.append(
                SourceResult(
                    source=name,
                    status="error",
                    data={"error": str(result)},
                    fetched_at=datetime.now(timezone.utc),
                    cached=False,
                )
            )

    return ind_type.value, results
