from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException

from ..db import get_connection
from ..schemas import AnalyzeRequest, AnalysisResponse, RecentLookupItem, StatsResponse
from ..services.demo_data import clear_demo_data, seed_demo_data
from ..services.ingestion import update_all_feeds
from ..services.reputation import analyze_value

router = APIRouter()


@router.post("/analyze", response_model=AnalysisResponse)
def analyze(request: AnalyzeRequest) -> AnalysisResponse:
    try:
        with get_connection() as connection:
            return analyze_value(connection, request.input)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get("/stats", response_model=StatsResponse)
def get_stats() -> StatsResponse:
    with get_connection() as connection:
        total_indicators = connection.execute("SELECT COUNT(*) AS value FROM indicators").fetchone()["value"]
        phishing_urls = connection.execute(
            """
            SELECT COUNT(*) AS value
            FROM indicators
            WHERE indicator_type = 'url' AND tags_json LIKE '%phishing%'
            """
        ).fetchone()["value"]
        malicious_ips = connection.execute(
            """
            SELECT COUNT(*) AS value
            FROM indicators
            WHERE indicator_type IN ('ip', 'cidr')
            """
        ).fetchone()["value"]
        demo_seeded = connection.execute(
            """
            SELECT EXISTS(
                SELECT 1
                FROM indicator_sources rel
                JOIN sources s ON s.id = rel.source_id
                WHERE s.key = 'demo_seed'
            ) AS value
            """
        ).fetchone()["value"]
        feeds = connection.execute(
            "SELECT key, name, status, last_success_at, last_error, url FROM sources ORDER BY name"
        ).fetchall()
    return StatsResponse(
        total_indicators=total_indicators,
        phishing_urls=phishing_urls,
        malicious_ips=malicious_ips,
        demo_seeded=bool(demo_seeded),
        feed_status=[dict(feed) for feed in feeds],
    )


@router.get("/recent-lookups", response_model=list[RecentLookupItem])
def recent_lookups() -> list[RecentLookupItem]:
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT query, hostname, verdict, risk_score, created_at
            FROM recent_lookups
            ORDER BY created_at DESC, id DESC
            LIMIT 10
            """
        ).fetchall()
    return [RecentLookupItem(**dict(row)) for row in rows]


@router.post("/update-feeds")
def update_feeds() -> dict[str, object]:
    with get_connection() as connection:
        results = update_all_feeds(connection)
    return {"status": "completed", "results": results}


@router.post("/seed-demo-data")
def seed_demo() -> dict[str, object]:
    with get_connection() as connection:
        return seed_demo_data(connection)


@router.delete("/seed-demo-data")
def clear_demo() -> dict[str, object]:
    with get_connection() as connection:
        return clear_demo_data(connection)
