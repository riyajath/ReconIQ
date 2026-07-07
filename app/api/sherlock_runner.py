"""
Sherlock — username OSINT via the open-source Sherlock tool.

Runs ``sherlock`` as a subprocess via ``asyncio.create_subprocess_exec``
to avoid blocking the event loop.

No API key required. Sherlock must be installed (``pip install sherlock-project``).
"""

import asyncio
import json
import shutil
from datetime import datetime, timezone

from app.core.cache import get_cached, set_cached
from app.models.schemas import SourceResult

SOURCE = "sherlock"
SUBPROCESS_TIMEOUT = 60  # generous — sherlock can be slow


async def fetch(indicator: str) -> SourceResult:
    """Run Sherlock username search for *indicator*."""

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

    # --- check that sherlock is installed ---
    sherlock_bin = shutil.which("sherlock")
    if sherlock_bin is None:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": "Sherlock is not installed. Install via: pip install sherlock-project"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    # --- run subprocess ---
    try:
        proc = await asyncio.create_subprocess_exec(
            sherlock_bin,
            indicator,
            "--print-found",
            "--no-color",
            "--timeout", "10",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=SUBPROCESS_TIMEOUT
        )
    except asyncio.TimeoutError:
        return SourceResult(
            source=SOURCE,
            status="error",
            data={"error": f"Sherlock timed out after {SUBPROCESS_TIMEOUT}s"},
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

    # --- parse output ---
    output = stdout.decode("utf-8", errors="replace")
    lines = [l.strip() for l in output.splitlines() if l.strip()]

    # Sherlock prints "[+] <site>: <url>" for found accounts
    found_accounts = []
    for line in lines:
        if line.startswith("[+]"):
            # Format: "[+] SiteName: https://..."
            parts = line[3:].strip()
            if ": " in parts:
                site, url = parts.split(": ", 1)
                found_accounts.append({"site": site.strip(), "url": url.strip()})

    if not found_accounts:
        return SourceResult(
            source=SOURCE,
            status="not_found",
            data={"message": f"No accounts found for username '{indicator}'"},
            fetched_at=datetime.now(timezone.utc),
            cached=False,
        )

    data = {
        "username": indicator,
        "accounts_found": len(found_accounts),
        "accounts": found_accounts[:50],  # cap for payload size
    }

    await set_cached(indicator, SOURCE, data)

    return SourceResult(
        source=SOURCE,
        status="ok",
        data=data,
        fetched_at=datetime.now(timezone.utc),
        cached=False,
    )
