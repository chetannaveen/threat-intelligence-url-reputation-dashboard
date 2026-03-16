from __future__ import annotations

import json
import sqlite3
from typing import Iterable

from ..models import FeedRunSummary, NormalizedIndicator
from ..feeds.feodo import FeodoTrackerCollector
from ..feeds.openphish import OpenPhishCollector
from ..feeds.spamhaus import SpamhausDropCollector
from ..feeds.urlhaus import UrlHausCollector


COLLECTORS = {
    "spamhaus_drop": SpamhausDropCollector(),
    "openphish": OpenPhishCollector(),
    "urlhaus": UrlHausCollector(),
    "feodo_tracker": FeodoTrackerCollector(),
}


def update_all_feeds(connection: sqlite3.Connection) -> list[dict[str, object]]:
    results = []
    for source_key, collector in COLLECTORS.items():
        results.append(_run_collector(connection, source_key, collector))
    return results


def _run_collector(connection: sqlite3.Connection, source_key: str, collector) -> dict[str, object]:
    source = connection.execute(
        "SELECT id, name FROM sources WHERE key = ?",
        (source_key,),
    ).fetchone()
    if source is None:
        raise ValueError(f"Source '{source_key}' is not configured.")

    feed_run_id = connection.execute(
        "INSERT INTO feed_runs (source_id, status) VALUES (?, 'running')",
        (source["id"],),
    ).lastrowid
    connection.execute(
        "UPDATE sources SET status = 'running', last_error = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (source["id"],),
    )

    try:
        raw_text = collector.fetch()
        indicators = collector.parse(raw_text)
        summary = _upsert_indicators(connection, source["id"], indicators)
        connection.execute(
            """
            UPDATE feed_runs
            SET finished_at = CURRENT_TIMESTAMP, status = 'success', indicators_processed = ?,
                indicators_inserted = ?, indicators_updated = ?
            WHERE id = ?
            """,
            (summary.processed, summary.inserted, summary.updated, feed_run_id),
        )
        connection.execute(
            """
            UPDATE sources
            SET status = 'success', last_success_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (source["id"],),
        )
        return {
            "source": source["name"],
            "status": "success",
            "processed": summary.processed,
            "inserted": summary.inserted,
            "updated": summary.updated,
        }
    except Exception as error:
        connection.execute(
            """
            UPDATE feed_runs
            SET finished_at = CURRENT_TIMESTAMP, status = 'error', error = ?
            WHERE id = ?
            """,
            (str(error), feed_run_id),
        )
        connection.execute(
            """
            UPDATE sources
            SET status = 'error', last_error = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (str(error), source["id"]),
        )
        return {
            "source": source["name"],
            "status": "error",
            "error": str(error),
        }


def _upsert_indicators(
    connection: sqlite3.Connection,
    source_id: int,
    indicators: Iterable[NormalizedIndicator],
) -> FeedRunSummary:
    summary = FeedRunSummary()
    for indicator in indicators:
        summary.processed += 1
        existing = connection.execute(
            """
            SELECT id FROM indicators
            WHERE normalized_value = ? AND indicator_type = ?
            """,
            (indicator.normalized_value, indicator.indicator_type),
        ).fetchone()

        if existing is None:
            indicator_id = connection.execute(
                """
                INSERT INTO indicators (
                    normalized_value, indicator_type, raw_value, canonical_host, confidence,
                    first_seen, last_seen, tags_json, metadata_json, network_start, network_end
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    indicator.normalized_value,
                    indicator.indicator_type,
                    indicator.raw_value,
                    indicator.canonical_host,
                    indicator.confidence,
                    indicator.first_seen,
                    indicator.last_seen,
                    json.dumps(indicator.tags),
                    json.dumps(indicator.metadata),
                    indicator.network_start,
                    indicator.network_end,
                ),
            ).lastrowid
            summary.inserted += 1
        else:
            indicator_id = existing["id"]
            connection.execute(
                """
                UPDATE indicators
                SET raw_value = ?, canonical_host = COALESCE(?, canonical_host),
                    confidence = MAX(confidence, ?), first_seen = COALESCE(first_seen, ?),
                    last_seen = COALESCE(?, last_seen), tags_json = ?, metadata_json = ?,
                    network_start = COALESCE(?, network_start), network_end = COALESCE(?, network_end),
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (
                    indicator.raw_value,
                    indicator.canonical_host,
                    indicator.confidence,
                    indicator.first_seen,
                    indicator.last_seen,
                    json.dumps(indicator.tags),
                    json.dumps(indicator.metadata),
                    indicator.network_start,
                    indicator.network_end,
                    indicator_id,
                ),
            )
            summary.updated += 1

        connection.execute(
            """
            INSERT INTO indicator_sources (
                indicator_id, source_id, external_id, confidence, first_seen, last_seen, raw_metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(indicator_id, source_id, external_id) DO UPDATE SET
                confidence = excluded.confidence,
                first_seen = COALESCE(indicator_sources.first_seen, excluded.first_seen),
                last_seen = COALESCE(excluded.last_seen, indicator_sources.last_seen),
                raw_metadata_json = excluded.raw_metadata_json,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                indicator_id,
                source_id,
                indicator.external_id or indicator.normalized_value,
                indicator.confidence,
                indicator.first_seen,
                indicator.last_seen,
                json.dumps(indicator.metadata),
            ),
        )
    return summary
