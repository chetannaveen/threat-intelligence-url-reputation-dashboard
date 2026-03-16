from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    input: str = Field(..., min_length=1, description="URL, domain, or IP to analyze")


class HighlightItem(BaseModel):
    field: str
    segment: str
    reason: str
    severity: Literal["low", "medium", "high"]
    start: Optional[int] = None
    end: Optional[int] = None


class FeedMatch(BaseModel):
    indicator: str
    indicator_type: str
    source: str
    confidence: float
    tags: list[str]
    metadata: dict[str, Any]
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


class HeuristicFinding(BaseModel):
    key: str
    title: str
    description: str
    score: int
    severity: Literal["low", "medium", "high"]


class AnalysisResponse(BaseModel):
    input: str
    normalized_input: str
    input_type: str
    hostname: Optional[str]
    registered_domain: Optional[str]
    decoded_hostname: Optional[str]
    threat_matches: list[FeedMatch]
    heuristics: list[HeuristicFinding]
    highlights: list[HighlightItem]
    risk_score: int
    verdict: Literal["Safe", "Low Risk", "Suspicious", "High Risk", "Known Malicious"]
    explanation: str


class FeedStatus(BaseModel):
    key: str
    name: str
    status: str
    last_success_at: Optional[str]
    last_error: Optional[str]
    url: str


class StatsResponse(BaseModel):
    total_indicators: int
    phishing_urls: int
    malicious_ips: int
    demo_seeded: bool
    feed_status: list[FeedStatus]


class RecentLookupItem(BaseModel):
    query: str
    hostname: Optional[str]
    verdict: str
    risk_score: int
    created_at: str
