from __future__ import annotations

import re

from ..config import KNOWN_BRANDS, PHISHING_KEYWORDS, SUSPICIOUS_TLDS
from ..schemas import HeuristicFinding, HighlightItem
from ..utils.text import find_keyword_offsets, levenshtein_distance, looks_random, normalize_confusables
from .highlights import build_highlight
from .normalization import ParsedInput


def analyze_suspicious_domain(parsed: ParsedInput) -> tuple[list[HeuristicFinding], list[HighlightItem]]:
    findings: list[HeuristicFinding] = []
    highlights: list[HighlightItem] = []
    hostname = parsed.hostname or ""
    decoded_hostname = parsed.decoded_hostname or hostname

    if "xn--" in hostname:
        findings.append(
            HeuristicFinding(
                key="punycode",
                title="Punycode or IDN usage",
                description=f"The hostname uses punycode and decodes to '{decoded_hostname}'.",
                score=18,
                severity="high",
            )
        )
        highlights.append(
            build_highlight(
                field="hostname",
                segment="xn--",
                reason="Punycode label detected; review decoded hostname carefully.",
                severity="high",
                source_text=hostname,
            )
        )

    if any(ord(character) > 127 for character in decoded_hostname):
        findings.append(
            HeuristicFinding(
                key="unicode",
                title="Non-ASCII hostname characters",
                description="The hostname contains Unicode characters, which may be legitimate but are also used in homoglyph attacks.",
                score=12,
                severity="medium",
            )
        )

    primary_label = decoded_hostname.split(".")[0] if decoded_hostname else ""
    normalized_label = normalize_confusables(primary_label.replace("-", ""))
    for brand in KNOWN_BRANDS:
        distance = levenshtein_distance(normalized_label, brand)
        if brand in normalized_label or distance <= 2:
            if primary_label == brand:
                continue
            findings.append(
                HeuristicFinding(
                    key=f"brand-{brand}",
                    title=f"Lookalike brand pattern: {brand}",
                    description=f"The hostname resembles the brand '{brand}' through substitutions or near-match spelling.",
                    score=30,
                    severity="high",
                )
            )
            suspicious_segment = _extract_brand_like_segment(hostname, brand)
            highlights.append(
                build_highlight(
                    field="hostname",
                    segment=suspicious_segment,
                    reason=f"Looks visually similar to '{brand}'.",
                    severity="high",
                    source_text=hostname,
                )
            )
            break

    for suspicious_pair, reason in (("rn", "Looks visually similar to 'm'"), ("0", "Replaces a letter with a digit"), ("1", "Replaces a letter with a digit")):
        if suspicious_pair in hostname:
            highlights.append(
                build_highlight(
                    field="hostname",
                    segment=suspicious_pair,
                    reason=reason,
                    severity="medium",
                    source_text=hostname,
                )
            )

    keyword_hits = []
    for keyword in PHISHING_KEYWORDS:
        matches = find_keyword_offsets(hostname, keyword)
        if matches:
            keyword_hits.append(keyword)
            highlights.append(
                build_highlight(
                    field="hostname",
                    segment=keyword,
                    reason="Phishing-related keyword appears in the domain.",
                    severity="medium",
                    source_text=hostname,
                )
            )

    if parsed.path:
        for keyword in PHISHING_KEYWORDS:
            if keyword in parsed.path.lower():
                keyword_hits.append(keyword)
                highlights.append(
                    build_highlight(
                        field="path",
                        segment=keyword,
                        reason="Phishing-related keyword appears in the URL path.",
                        severity="medium",
                        source_text=parsed.path,
                    )
                )

    if keyword_hits:
        findings.append(
            HeuristicFinding(
                key="keyword-stuffing",
                title="Phishing keyword stuffing",
                description=f"The input contains phishing-associated keywords: {', '.join(sorted(set(keyword_hits)))}.",
                score=min(18, 6 + len(set(keyword_hits)) * 4),
                severity="high" if len(set(keyword_hits)) >= 2 else "medium",
            )
        )

    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        findings.append(
            HeuristicFinding(
                key="hyphenation",
                title="Excessive hyphenation",
                description="The hostname uses many hyphens, a common trait in deceptive phishing domains.",
                score=8,
                severity="medium",
            )
        )

    suffix = parsed.registered_domain.split(".")[-1] if parsed.registered_domain and "." in parsed.registered_domain else ""
    if suffix in SUSPICIOUS_TLDS:
        findings.append(
            HeuristicFinding(
                key="suspicious-tld",
                title="Suspicious or abused TLD",
                description=f"The domain uses the '.{suffix}' TLD, which frequently appears in abuse campaigns.",
                score=10,
                severity="medium",
            )
        )

    if parsed.subdomain and any(keyword in parsed.subdomain.lower() for keyword in PHISHING_KEYWORDS + KNOWN_BRANDS):
        findings.append(
            HeuristicFinding(
                key="misleading-subdomain",
                title="Misleading subdomain",
                description="The subdomain contains brand or account-security wording that can mislead users.",
                score=10,
                severity="medium",
            )
        )

    if looks_random(primary_label):
        findings.append(
            HeuristicFinding(
                key="randomness",
                title="Random-looking hostname",
                description="The primary label has high entropy and resembles algorithmically generated or disposable infrastructure.",
                score=9,
                severity="medium",
            )
        )

    if re.search(r"[^\w\-.]", decoded_hostname):
        findings.append(
            HeuristicFinding(
                key="special-chars",
                title="Special characters in hostname",
                description="The hostname contains unusual special characters, which can increase spoofing risk.",
                score=7,
                severity="medium",
            )
        )

    return findings, _deduplicate_highlights(highlights)


def _extract_brand_like_segment(hostname: str, brand: str) -> str:
    normalized = normalize_confusables(hostname.split(".")[0])
    if brand in normalized:
        index = normalized.index(brand)
        base_label = hostname.split(".")[0]
        return base_label[index : index + len(brand)]
    return hostname.split(".")[0]


def _deduplicate_highlights(highlights: list[HighlightItem]) -> list[HighlightItem]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[HighlightItem] = []
    for item in highlights:
        key = (item.field, item.segment, item.reason)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique
