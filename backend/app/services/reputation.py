from __future__ import annotations

import json
import sqlite3

from ..schemas import AnalysisResponse, FeedMatch
from .normalization import parse_input
from .scoring import score_analysis
from .suspicious import analyze_suspicious_domain


def analyze_value(connection: sqlite3.Connection, raw_input: str) -> AnalysisResponse:
    parsed = parse_input(raw_input)
    matches = lookup_matches(connection, parsed)
    heuristics, highlights = analyze_suspicious_domain(parsed)
    risk_score, verdict = score_analysis(matches, heuristics)

    explanation = _build_explanation(matches, heuristics, verdict)
    result = AnalysisResponse(
        input=raw_input,
        normalized_input=parsed.normalized_input,
        input_type=parsed.input_type,
        hostname=parsed.hostname,
        registered_domain=parsed.registered_domain,
        decoded_hostname=parsed.decoded_hostname,
        threat_matches=matches,
        heuristics=heuristics,
        highlights=highlights,
        risk_score=risk_score,
        verdict=verdict,
        explanation=explanation,
    )
    _store_lookup(connection, result)
    return result


def lookup_matches(connection: sqlite3.Connection, parsed) -> list[FeedMatch]:
    candidates = {parsed.hostname, parsed.registered_domain, parsed.normalized_input}
    candidates = {candidate for candidate in candidates if candidate}
    matches: list[FeedMatch] = []

    if candidates:
        placeholders = ", ".join("?" for _ in candidates)
        rows = connection.execute(
            f"""
            SELECT i.normalized_value, i.indicator_type, i.tags_json, i.metadata_json, i.first_seen,
                   i.last_seen, i.confidence, s.name AS source_name
            FROM indicators i
            JOIN indicator_sources rel ON rel.indicator_id = i.id
            JOIN sources s ON s.id = rel.source_id
            WHERE i.normalized_value IN ({placeholders})
            """,
            tuple(candidates),
        ).fetchall()
        matches.extend(_rows_to_matches(rows))

    if parsed.input_type == "url":
        rows = connection.execute(
            """
            SELECT i.normalized_value, i.indicator_type, i.tags_json, i.metadata_json, i.first_seen,
                   i.last_seen, i.confidence, s.name AS source_name
            FROM indicators i
            JOIN indicator_sources rel ON rel.indicator_id = i.id
            JOIN sources s ON s.id = rel.source_id
            WHERE i.indicator_type = 'url' AND i.normalized_value = ?
            """,
            (parsed.normalized_input,),
        ).fetchall()
        matches.extend(_rows_to_matches(rows))

    if parsed.ip_integer is not None:
        rows = connection.execute(
            """
            SELECT i.normalized_value, i.indicator_type, i.tags_json, i.metadata_json, i.first_seen,
                   i.last_seen, i.confidence, s.name AS source_name
            FROM indicators i
            JOIN indicator_sources rel ON rel.indicator_id = i.id
            JOIN sources s ON s.id = rel.source_id
            WHERE
                (i.indicator_type = 'ip' AND i.normalized_value = ?)
                OR
                (i.indicator_type = 'cidr' AND ? BETWEEN i.network_start AND i.network_end)
            """,
            (parsed.ip_value, parsed.ip_integer),
        ).fetchall()
        matches.extend(_rows_to_matches(rows))

    deduplicated: dict[tuple[str, str, str], FeedMatch] = {}
    for match in matches:
        deduplicated[(match.indicator, match.indicator_type, match.source)] = match
    return list(deduplicated.values())


def _rows_to_matches(rows) -> list[FeedMatch]:
    matches: list[FeedMatch] = []
    for row in rows:
        matches.append(
            FeedMatch(
                indicator=row["normalized_value"],
                indicator_type=row["indicator_type"],
                source=row["source_name"],
                confidence=float(row["confidence"]),
                tags=json.loads(row["tags_json"]),
                metadata=json.loads(row["metadata_json"]),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
            )
        )
    return matches


def _store_lookup(connection: sqlite3.Connection, result: AnalysisResponse) -> None:
    connection.execute(
        """
        INSERT INTO recent_lookups (query, normalized_input, hostname, verdict, risk_score, result_json)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            result.input,
            result.normalized_input,
            result.hostname,
            result.verdict,
            result.risk_score,
            result.model_dump_json(),
        ),
    )
    connection.execute(
        """
        DELETE FROM recent_lookups
        WHERE id NOT IN (
            SELECT id FROM recent_lookups
            ORDER BY created_at DESC, id DESC
            LIMIT 25
        )
        """
    )


def _build_explanation(matches: list[FeedMatch], heuristics, verdict: str) -> str:
    if matches:
        sources = ", ".join(sorted({match.source for match in matches}))
        return f"The input matched public threat-intelligence feeds ({sources}), so the verdict is {verdict}."
    if heuristics:
        return f"No direct feed match was found, but deceptive-domain heuristics raised the verdict to {verdict}."
    return "No feed matches or significant spoofing heuristics were detected."
