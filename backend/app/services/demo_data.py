from __future__ import annotations

import json
import sqlite3

from ..services.ingestion import _upsert_indicators
from ..models import NormalizedIndicator

DEMO_SOURCE_KEY = "demo_seed"


def seed_demo_data(connection: sqlite3.Connection) -> dict[str, object]:
    source = connection.execute(
        "SELECT id, name FROM sources WHERE key = ?",
        (DEMO_SOURCE_KEY,),
    ).fetchone()
    if source is None:
        raise ValueError("Demo source is not configured.")

    indicators = [
        NormalizedIndicator(
            normalized_value="https://login-alert-microsoft-support.example/path",
            indicator_type="url",
            raw_value="https://login-alert-microsoft-support.example/path",
            canonical_host="login-alert-microsoft-support.example",
            confidence=0.98,
            tags=["demo", "phishing", "url"],
            metadata={"demo": True, "scenario": "phishing_url"},
            external_id="demo-url-1",
        ),
        NormalizedIndicator(
            normalized_value="paypa1-verification-secure.com",
            indicator_type="domain",
            raw_value="paypa1-verification-secure.com",
            canonical_host="paypa1-verification-secure.com",
            confidence=0.84,
            tags=["demo", "phishing", "domain"],
            metadata={"demo": True, "scenario": "lookalike_domain"},
            external_id="demo-domain-1",
        ),
        NormalizedIndicator(
            normalized_value="185.172.128.44",
            indicator_type="ip",
            raw_value="185.172.128.44",
            confidence=0.91,
            tags=["demo", "c2", "ip"],
            metadata={"demo": True, "scenario": "malicious_ip"},
            network_start=3115618348,
            network_end=3115618348,
            external_id="demo-ip-1",
        ),
    ]
    summary = _upsert_indicators(connection, source["id"], indicators)

    demo_lookups = [
        ("microsoft.com", "microsoft.com", "microsoft.com", "Safe", 2, {"demo_seeded": True}),
        ("rnicrosoft.com", "rnicrosoft.com", "rnicrosoft.com", "Suspicious", 42, {"demo_seeded": True}),
        (
            "micr0soft-login-secure.com",
            "micr0soft-login-secure.com",
            "micr0soft-login-secure.com",
            "High Risk",
            68,
            {"demo_seeded": True},
        ),
    ]
    for query, normalized_input, hostname, verdict, risk_score, payload in demo_lookups:
        exists = connection.execute(
            """
            SELECT 1 FROM recent_lookups
            WHERE query = ? AND result_json LIKE '%"demo_seeded": true%'
            """,
            (query,),
        ).fetchone()
        if exists:
            continue
        connection.execute(
            """
            INSERT INTO recent_lookups (query, normalized_input, hostname, verdict, risk_score, result_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (query, normalized_input, hostname, verdict, risk_score, json.dumps(payload)),
        )

    connection.execute(
        """
        UPDATE sources
        SET status = 'seeded', last_success_at = CURRENT_TIMESTAMP, last_error = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (source["id"],),
    )

    return {
        "status": "seeded",
        "source": source["name"],
        "inserted": summary.inserted,
        "updated": summary.updated,
    }


def clear_demo_data(connection: sqlite3.Connection) -> dict[str, object]:
    source = connection.execute(
        "SELECT id, name FROM sources WHERE key = ?",
        (DEMO_SOURCE_KEY,),
    ).fetchone()
    if source is None:
        raise ValueError("Demo source is not configured.")

    indicator_ids = [
        row["indicator_id"]
        for row in connection.execute(
            "SELECT indicator_id FROM indicator_sources WHERE source_id = ?",
            (source["id"],),
        ).fetchall()
    ]

    deleted_links = connection.execute(
        "DELETE FROM indicator_sources WHERE source_id = ?",
        (source["id"],),
    ).rowcount

    deleted_indicators = 0
    for indicator_id in indicator_ids:
        still_linked = connection.execute(
            "SELECT 1 FROM indicator_sources WHERE indicator_id = ? LIMIT 1",
            (indicator_id,),
        ).fetchone()
        if still_linked:
            continue
        deleted_indicators += connection.execute(
            "DELETE FROM indicators WHERE id = ?",
            (indicator_id,),
        ).rowcount

    deleted_lookups = connection.execute(
        """
        DELETE FROM recent_lookups
        WHERE result_json LIKE '%"demo_seeded": true%'
        """,
    ).rowcount

    connection.execute("DELETE FROM feed_runs WHERE source_id = ?", (source["id"],))
    connection.execute(
        """
        UPDATE sources
        SET status = 'idle', last_error = NULL, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (source["id"],),
    )

    return {
        "status": "cleared",
        "source": source["name"],
        "deleted_links": deleted_links,
        "deleted_indicators": deleted_indicators,
        "deleted_lookups": deleted_lookups,
    }
