# 🛡️ ReconIQ - OSINT Tool

A real-time, multi-source OSINT aggregation tool built for **SOC analysts and blue team operators**. Enter any indicator - IP address, domain, email, or username - and receive a unified intelligence report drawn from multiple open-source feeds simultaneously.

Built with **FastAPI**, async Python, and a cache-first architecture designed to be sustainable on free-tier API quotas.

---

## Why This Exists

During security operations, analysts routinely pivot across half a dozen browser tabs - VirusTotal, Shodan, AbuseIPDB, WHOIS lookups - just to triage a single indicator. This tool collapses that workflow into a single query:

1. **Paste an indicator** into the search bar
2. **Auto-detection** classifies it as IP / Domain / Email / Username
3. **Concurrent fan-out** queries all relevant OSINT sources in parallel
4. **Unified results** render on a single dashboard, normalized into a common schema

This is not a toy wrapper around one API. It demonstrates real-world engineering patterns used in production threat intelligence platforms: async concurrency, cache-aware architecture, graceful failure isolation, and normalized data schemas.

---

## Architecture

```
                           ┌─────────────────────┐
                           │   User enters IOC    │
                           │   (search bar)       │
                           └─────────┬───────────┘
                                     │
                                     ▼
                           ┌─────────────────────┐
                           │  Indicator Detector  │
                           │  (regex classifier)  │
                           └─────────┬───────────┘
                                     │
                        ┌────────────┼────────────┐
                        ▼            ▼            ▼
                    ┌───────┐  ┌──────────┐  ┌─────────┐
                    │  IP   │  │  Domain  │  │Email/User│
                    └───┬───┘  └────┬─────┘  └────┬────┘
                        │           │              │
              ┌─────────┼─────┐    ┌┼──────┐      │
              ▼         ▼     ▼    ▼▼      ▼      ▼
         ┌────────┐ ┌─────┐ ┌────┐┌────┐┌─────┐┌─────────┐
         │ Shodan │ │ VT  │ │AIDB││crt ││WHOIS││LeakCheck│
         │InterDB │ │     │ │    ││.sh ││     ││/Sherlock│
         └───┬────┘ └──┬──┘ └─┬──┘└─┬──┘└──┬──┘└────┬────┘
             │         │      │     │      │        │
             └────┬────┘──────┘─────┘──────┘────────┘
                  │  asyncio.gather(*tasks,
                  │  return_exceptions=True)
                  ▼
         ┌────────────────────┐
         │  SQLite Cache      │  ← Check BEFORE every
         │  (TTL-based)       │    external API call
         └────────┬───────────┘
                  │
                  ▼
         ┌────────────────────┐
         │  Normalized Schema │  ← Every source maps to
         │  (SourceResult)    │    the same Pydantic model
         └────────┬───────────┘
                  │
                  ▼
         ┌────────────────────┐
         │  Jinja2 Results    │  ← Source-agnostic cards,
         │  Dashboard         │    colour-coded by status
         └────────────────────┘
```

### Three-Layer Design

| Layer | Location | Responsibility |
|-------|----------|----------------|
| **Routers** | `app/api/*.py` | One module per source. Each has `async def fetch(indicator) -> SourceResult`. Raw HTTP call + basic parsing. No business logic. |
| **Aggregator** | `app/core/aggregator.py` | Detects indicator type → selects sources → fires all via `asyncio.gather` → catches per-source exceptions. |
| **Schema** | `app/models/schemas.py` | `SourceResult` Pydantic model: `source`, `status`, `data`, `fetched_at`, `cached`. Frontend only ever consumes this - never raw API JSON. |

---

## Integrated Sources

| Source | Indicator | Auth | Free-Tier Limits | Notes |
|--------|-----------|------|-------------------|-------|
| **Shodan InternetDB** | IP | None (fully free) | Unlimited | Ports, hostnames, CPEs, vulns, tags |
| **VirusTotal** | IP, Domain | API key (free) | 4 req/min, 500/day | Reputation scores, analysis stats |
| **AbuseIPDB** | IP | API key (free) | 1,000 checks/day | Abuse confidence score, report counts |
| **crt.sh** | Domain | None (fully free) | Unlimited | Certificate Transparency log search |
| **python-whois** | Domain | None (library) | N/A | WHOIS registration data, wrapped via `asyncio.to_thread` |
| **LeakCheck.io** | Email | API key (free tier) | Limited lookups | Breach/leak data - used as HIBP alternative |
| **Sherlock** | Username | None (CLI tool) | N/A | Username OSINT via `asyncio.create_subprocess_exec` |

> **Honest note on HIBP:** HaveIBeenPwned now requires a paid API key. LeakCheck.io is used as a free-tier alternative. This is documented here rather than hidden.

---

## Cache Design

The cache is the **single most important feature** for free-tier sustainability.

```
Cache key:  {indicator}:{source}
Storage:    SQLite via aiosqlite (non-blocking)
Default TTL: 1 hour
Slow TTL:    24 hours (WHOIS, crt.sh - data changes infrequently)
```

**Every source module checks the cache before making any external call.** On a cache hit, the result is returned immediately with `status: "cached"` and `cached: true` - the frontend renders this with a distinct visual style so the analyst knows they're looking at cached intelligence.

---

## How to Run Locally

### Prerequisites
- Python 3.11+
- Git

### Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/reconiq-osint-tool.git
cd reconiq-osint-tool

# Create virtual environment
python -m venv .venv

# Activate it
# Windows:
.venv\Scripts\activate
# Linux/Mac:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# (Optional) Install Sherlock for username lookups
pip install sherlock-project
```

### Configure API Keys

Create a `.env` file in the project root:

```env
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
LEAKCHECK_API_KEY=your_key_here
```

> **Keys are optional.** The tool works without them - sources that need missing keys will show as graceful error cards, not crashes. Shodan, crt.sh, and WHOIS work with zero configuration.

### Run

```bash
uvicorn app.main:app --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser.

---

## Routes

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Landing page with search bar |
| `POST` | `/search` | Form submission → redirects to results |
| `GET` | `/results/{indicator}` | Triggers aggregation, renders dashboard |
| `GET` | `/api/query/{indicator}` | Pure JSON endpoint (for scripts/testing) |
| `GET` | `/history` | Past searches from SQLite |

---

## Project Structure

```
reconiq-osint-tool/
├── app/
│   ├── main.py                  # FastAPI app, lifespan, routes
│   ├── api/
│   │   ├── virustotal.py        # IP + Domain reputation
│   │   ├── abuseipdb.py         # IP abuse reports
│   │   ├── shodan.py            # Shodan InternetDB (free, no key)
│   │   ├── whois_lookup.py      # WHOIS via asyncio.to_thread
│   │   ├── crtsh.py             # Certificate Transparency
│   │   ├── leakcheck.py         # Email breach data
│   │   └── sherlock_runner.py   # Username OSINT (subprocess)
│   ├── core/
│   │   ├── aggregator.py        # Fan-out query engine
│   │   ├── cache.py             # SQLite cache + search history
│   │   └── indicator.py         # Type detection (IP/Domain/Email/Username)
│   └── models/
│       └── schemas.py           # SourceResult Pydantic model
├── templates/
│   ├── base.html                # Shared layout + nav
│   ├── index.html               # Search page with live type detection
│   ├── results.html             # Results dashboard (card grid)
│   └── history.html             # Search history table
├── static/
│   └── style.css                # Dark theme design system
├── .env                         # API keys (never committed)
├── .gitignore
├── requirements.txt
├── render.yaml                  # Render.com deployment config
└── README.md
```

---

## Error Handling Philosophy

This tool is designed so that **no single source failure can crash the whole query:**

- Each source module handles its own HTTP timeouts (10s), 429 rate limits, 404 not-found, and 5xx errors
- The aggregator uses `asyncio.gather(*tasks, return_exceptions=True)` - exceptions are caught per-source
- Failed sources render as **red error cards** on the frontend with a human-readable message
- Missing API keys show as error cards, not stack traces
- Raw API keys and error tracebacks are **never exposed** to the frontend

---

## MITRE ATT&CK Relevance

This project directly supports the following MITRE ATT&CK knowledge areas:

| ID | Name | How This Tool Helps |
|----|------|---------------------|
| **TA0043** | Reconnaissance | Aggregates the same OSINT sources that adversaries use during recon - enabling defenders to see what attackers see |
| **T1596** | Search Open Technical Databases | Queries Shodan, crt.sh, WHOIS - the exact databases used in sub-techniques .001 through .005 |
| **T1589** | Gather Victim Identity Information | LeakCheck queries mirror what attackers do to harvest breached credentials |

This tool is built for the **defender's side** of these techniques - enriching threat intelligence and accelerating indicator triage during incident response.

---

## Tech Stack

| Component | Technology | Rationale |
|-----------|-----------|-----------|
| Backend | FastAPI (Python 3.11+) | Native async/await for concurrent API fan-out |
| HTTP Client | httpx (async) | Non-blocking HTTP - never uses `requests` |
| Database | SQLite via aiosqlite | Non-blocking cache + history, zero infrastructure |
| Templates | Jinja2 + vanilla JS | No build toolchain, no framework overhead |
| Styling | Vanilla CSS | Glassmorphism dark theme, fully custom |
| Deployment | Render.com | Standard web service with full process lifecycle |

---

## License

MIT
