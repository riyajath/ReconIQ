"""
SQLite cache layer (async via aiosqlite).

Design:
  - Cache key = (indicator, source)
  - Default TTL: 1 hour; slow-changing sources (WHOIS, crt.sh): 24 hours
  - Always check cache *before* making any external API call
  - Also stores search history for the /history page
"""

import json
import time
from pathlib import Path

import aiosqlite

DB_PATH = Path(__file__).resolve().parent.parent.parent / "cache.db"

# TTLs in seconds
DEFAULT_TTL = 3600  # 1 hour
SLOW_CHANGE_TTL = 86400  # 24 hours for WHOIS, crt.sh

SLOW_SOURCES = {"whois", "crtsh"}


async def init_db() -> None:
    """Create tables if they don't already exist."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS cache (
                indicator  TEXT    NOT NULL,
                source     TEXT    NOT NULL,
                result_json TEXT   NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (indicator, source)
            )
            """
        )
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS search_history (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator      TEXT    NOT NULL,
                indicator_type TEXT    NOT NULL,
                searched_at    REAL    NOT NULL
            )
            """
        )
        await db.commit()


# ---------------------------------------------------------------------------
# Cache read / write
# ---------------------------------------------------------------------------

async def get_cached(indicator: str, source: str) -> dict | None:
    """Return cached result dict if present and not expired, else ``None``."""
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            "SELECT result_json, expires_at FROM cache "
            "WHERE indicator = ? AND source = ?",
            (indicator.lower(), source),
        )
        row = await cursor.fetchone()
        if row and row[1] > time.time():
            return json.loads(row[0])
    return None


async def set_cached(indicator: str, source: str, result: dict) -> None:
    """Write a result to cache with the appropriate TTL."""
    ttl = SLOW_CHANGE_TTL if source in SLOW_SOURCES else DEFAULT_TTL
    expires_at = int(time.time()) + ttl
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT OR REPLACE INTO cache "
            "(indicator, source, result_json, expires_at) VALUES (?, ?, ?, ?)",
            (indicator.lower(), source, json.dumps(result), expires_at),
        )
        await db.commit()


# ---------------------------------------------------------------------------
# Search history
# ---------------------------------------------------------------------------

async def record_search(indicator: str, indicator_type: str) -> None:
    """Log a search for the /history page."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO search_history (indicator, indicator_type, searched_at) "
            "VALUES (?, ?, ?)",
            (indicator, indicator_type, time.time()),
        )
        await db.commit()


async def get_search_history(limit: int = 50) -> list[dict]:
    """Return the most recent searches, newest first."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT indicator, indicator_type, searched_at "
            "FROM search_history ORDER BY searched_at DESC LIMIT ?",
            (limit,),
        )
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

async def purge_expired() -> None:
    """Delete all expired cache entries."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "DELETE FROM cache WHERE expires_at < ?", (int(time.time()),)
        )
        await db.commit()
