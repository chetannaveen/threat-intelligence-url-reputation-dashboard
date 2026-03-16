from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional

from .config import DATABASE_PATH, FEED_DEFINITIONS


def _connect(db_path: Optional[Path] = None) -> sqlite3.Connection:
    resolved_path = db_path or DATABASE_PATH
    connection = sqlite3.connect(resolved_path, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    return connection


@contextmanager
def get_connection(db_path: Optional[Path] = None) -> Generator[sqlite3.Connection, None, None]:
    connection = _connect(db_path)
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def init_db(db_path: Optional[Path] = None) -> None:
    with get_connection(db_path) as connection:
        connection.executescript(
            """
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL DEFAULT 'idle',
                last_success_at TEXT,
                last_error TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                normalized_value TEXT NOT NULL,
                indicator_type TEXT NOT NULL,
                raw_value TEXT NOT NULL,
                canonical_host TEXT,
                confidence REAL NOT NULL DEFAULT 0.5,
                first_seen TEXT,
                last_seen TEXT,
                tags_json TEXT NOT NULL DEFAULT '[]',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                network_start INTEGER,
                network_end INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(normalized_value, indicator_type)
            );

            CREATE TABLE IF NOT EXISTS indicator_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator_id INTEGER NOT NULL,
                source_id INTEGER NOT NULL,
                external_id TEXT,
                confidence REAL NOT NULL DEFAULT 0.5,
                first_seen TEXT,
                last_seen TEXT,
                raw_metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(indicator_id, source_id, external_id),
                FOREIGN KEY(indicator_id) REFERENCES indicators(id) ON DELETE CASCADE,
                FOREIGN KEY(source_id) REFERENCES sources(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS feed_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_id INTEGER NOT NULL,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                finished_at TEXT,
                status TEXT NOT NULL,
                indicators_processed INTEGER NOT NULL DEFAULT 0,
                indicators_inserted INTEGER NOT NULL DEFAULT 0,
                indicators_updated INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                FOREIGN KEY(source_id) REFERENCES sources(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS recent_lookups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT NOT NULL,
                normalized_input TEXT NOT NULL,
                hostname TEXT,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_indicators_type_value
            ON indicators(indicator_type, normalized_value);

            CREATE INDEX IF NOT EXISTS idx_indicators_host
            ON indicators(canonical_host);

            CREATE INDEX IF NOT EXISTS idx_indicators_network_range
            ON indicators(network_start, network_end);

            CREATE INDEX IF NOT EXISTS idx_recent_lookups_created_at
            ON recent_lookups(created_at DESC);
            """
        )

        for key, feed in FEED_DEFINITIONS.items():
            connection.execute(
                """
                INSERT INTO sources (key, name, url, description)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    name = excluded.name,
                    url = excluded.url,
                    description = excluded.description,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (key, feed["name"], feed["url"], feed["description"]),
            )
