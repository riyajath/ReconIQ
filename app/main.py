"""
FastAPI application entry-point.

- Initialises SQLite on startup via lifespan
- Mounts static files and Jinja2 templates
- Defines all routes: /, /search, /results/{indicator}, /api/query/{indicator}, /history
"""

import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.core import cache
from app.core.aggregator import aggregate
from app.models.schemas import SearchResponse

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent  # project root


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup: init DB.  Shutdown: nothing special (SQLite handles itself)."""
    await cache.init_db()
    yield


app = FastAPI(title="ReconIQ - OSINT Tool", lifespan=lifespan)

# Static assets & templates ------------------------------------------------
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Landing page with search bar."""
    return templates.TemplateResponse(request=request, name="index.html")


@app.post("/search")
async def search(indicator: str = Form(...)):
    """Accept form submission, redirect to results page."""
    return RedirectResponse(url=f"/results/{indicator}", status_code=303)


@app.get("/results/{indicator}", response_class=HTMLResponse)
async def results(request: Request, indicator: str):
    """Trigger aggregation and render results dashboard."""
    ind_type, source_results = await aggregate(indicator)
    return templates.TemplateResponse(
        request=request,
        name="results.html",
        context={
            "indicator": indicator,
            "indicator_type": ind_type,
            "results": source_results,
        },
    )


@app.get("/api/query/{indicator}", response_model=SearchResponse)
async def api_query(indicator: str):
    """Pure JSON endpoint for programmatic access / testing."""
    ind_type, source_results = await aggregate(indicator)
    return SearchResponse(
        indicator=indicator,
        indicator_type=ind_type,
        results=source_results,
    )


@app.get("/history", response_class=HTMLResponse)
async def history(request: Request):
    """Show past searches from SQLite."""
    searches = await cache.get_search_history()
    return templates.TemplateResponse(
        request=request,
        name="history.html",
        context={"searches": searches},
    )
