from __future__ import annotations

from ..schemas import FeedMatch, HeuristicFinding


def score_analysis(threat_matches: list[FeedMatch], heuristics: list[HeuristicFinding]) -> tuple[int, str]:
    score = 0

    for match in threat_matches:
        if match.indicator_type == "url":
            score += 45
        elif match.indicator_type in {"ip", "cidr"}:
            score += 35
        else:
            score += 30
        score += int(match.confidence * 10)

    score += sum(finding.score for finding in heuristics)
    score = min(score, 100)

    if any(match.indicator_type in {"url", "ip", "cidr", "domain"} for match in threat_matches):
        return score, "Known Malicious" if score >= 60 else "High Risk"
    if score >= 65:
        return score, "High Risk"
    if score >= 30:
        return score, "Suspicious"
    if score >= 10:
        return score, "Low Risk"
    return score, "Safe"
