from __future__ import annotations

from pathlib import Path

from app.db import init_db, get_connection
from app.services.reputation import analyze_value
from app.services.normalization import parse_input


def test_normalization_extracts_registered_domain() -> None:
    parsed = parse_input("https://login.microsoft.com.security-alert.example.zip/auth")
    assert parsed.hostname == "login.microsoft.com.security-alert.example.zip"
    assert parsed.registered_domain == "example.zip"


def test_suspicious_variant_scores_high() -> None:
    temp_db = Path("test-threat.db")
    if temp_db.exists():
        temp_db.unlink()

    try:
        init_db(temp_db)
        with get_connection(temp_db) as connection:
            result = analyze_value(connection, "micr0soft-login-secure.com")
        assert result.verdict in {"Suspicious", "High Risk"}
        assert any("keyword" in item.key for item in result.heuristics)
    finally:
        if temp_db.exists():
            temp_db.unlink()


def test_legitimate_brand_domain_is_not_flagged_as_lookalike() -> None:
    temp_db = Path("test-threat.db")
    if temp_db.exists():
        temp_db.unlink()

    try:
        init_db(temp_db)
        with get_connection(temp_db) as connection:
            result = analyze_value(connection, "microsoft.com")
        assert result.verdict in {"Safe", "Low Risk"}
        assert all(not item.key.startswith("brand-") for item in result.heuristics)
    finally:
        if temp_db.exists():
            temp_db.unlink()
