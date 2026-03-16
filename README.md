# Threat Intelligence URL Reputation Dashboard

## 1. Project Overview

Threat Intelligence URL Reputation Dashboard is a lightweight web application that aggregates public threat-intelligence feeds and combines them with suspicious-domain heuristics. A user can submit a URL, domain, or IP address and receive:

- direct feed matches
- matched indicator type
- source feed attribution
- heuristic suspicion findings
- highlighted suspicious characters or segments
- a unified risk score and verdict

The dashboard is the primary product. It is not a CLI-first project.

## 2. Why This Tool Exists

Many domains used in phishing and malware delivery never appear in public feeds immediately. Feed-only reputation misses lookalike domains such as `rnicrosoft.com` or `micr0soft-login-secure.com`. This project closes that gap by combining:

- threat-intelligence aggregation
- normalization and exact matching
- spoofing and typo-squatting analysis
- visual explanation for suspicious characters and segments

## 3. Features

- FastAPI backend with REST API
- SQLite-backed normalized indicator store
- public feed ingestion for Spamhaus DROP, OpenPhish, URLHaus, and Feodo Tracker
- URL/domain/IP analysis endpoint
- suspicious-domain heuristics for spoofing and phishing-style naming
- punycode decoding and Unicode suspiciousness checks
- visual highlight generation for deceptive segments
- recent lookup history
- feed and indicator statistics
- lightweight responsive dashboard frontend

## 4. Architecture Overview

```text
Feeds
  - Spamhaus DROP
  - OpenPhish
  - URLHaus
  - Feodo Tracker
        |
        v
Collectors / Parsers
        |
        v
Normalization Layer
        |
        v
SQLite Database
        |
        v
Reputation + Suspicious Domain Analysis Engine
        |
        v
FastAPI REST API
        |
        v
Frontend Dashboard
```

## 5. Data Sources

- Spamhaus DROP list
- OpenPhish feed
- URLHaus online CSV feed
- Feodo Tracker IP blocklist

These sources are publicly available and can be refreshed from the dashboard or API.

## 6. How URL Reputation Analysis Works

1. The input is parsed as a URL, domain, or IP.
2. The application extracts normalized comparables such as full URL, hostname, registered domain, subdomain, path, and IP.
3. The reputation engine searches the database for:
   - exact URL matches
   - hostname or registered-domain matches
   - exact IP matches
   - CIDR containment for network feeds such as Spamhaus DROP
4. Feed matches are returned with metadata and confidence.

## 7. How Suspicious Domain Detection Works

The heuristic engine inspects the hostname and path for deceptive patterns such as:

- punycode or IDN usage
- non-ASCII characters
- homoglyph or lookalike substitutions
- typo-squatting against a curated brand list
- phishing keywords like `login`, `verify`, `secure`, and `update`
- excessive hyphenation
- misleading subdomains
- suspicious TLDs
- long high-entropy labels that look generated

## 8. How Highlighting Works

The backend returns structured highlight objects with:

- field name, such as `hostname` or `path`
- suspicious segment
- severity
- explanation
- optional offsets

The frontend renders these as annotated visual markers so users can see exactly which part of a domain looks deceptive.

## 9. Risk Scoring Logic

The final score combines:

- threat-feed matches
- indicator type severity
- feed confidence
- spoofing heuristics
- punycode and Unicode suspiciousness
- brand lookalike detection
- phishing keyword density

Verdict classes:

- `Safe`
- `Low Risk`
- `Suspicious`
- `High Risk`
- `Known Malicious`

Feed matches dominate the final verdict. Domains with no direct match can still score as suspicious or high risk if they strongly resemble phishing infrastructure.

## Algorithms and Heuristics Used

### indicator normalization

Each feed record is normalized into a common schema with `normalized_value`, `indicator_type`, host context, timestamps, tags, confidence, and source metadata.

### URL parsing and canonicalization

The analyzer canonicalizes URLs with `urllib.parse`, lowercases hostnames, decodes punycode labels when possible, and derives comparable artifacts such as hostname, registered domain, subdomain, path, and IP.

### threat feed matching

The lookup engine performs exact matches for URLs, domains, and IPs. For CIDR-based feeds such as Spamhaus DROP, it converts networks to integer ranges and performs range containment checks for IP inputs.

### suspicious-character detection

The analyzer flags suspicious substitutions such as `0 -> o`, `1 -> l`, and `rn -> m`, and highlights those segments for the UI.

### homoglyph / lookalike detection

The project uses substitution-aware normalization plus edit-distance checks against a curated brand list to detect domains that resemble well-known brands after confusable characters are normalized.

### punycode detection and decoding

Host labels starting with `xn--` are flagged and decoded. The decoded form is returned so the UI can clearly mark internationalized domains that deserve extra scrutiny.

### typo-squatting heuristics

Brand similarity, substitutions, near-miss spellings, and appended phishing keywords are combined to detect typo-squatting and spoofing patterns.

### phishing keyword heuristics

The engine searches hostnames and paths for terms like `login`, `verify`, `secure`, `update`, and `account`, then raises suspicion when those terms appear in branding or account-related contexts.

### risk scoring

Threat-intel matches contribute the largest score. Heuristics contribute additive suspicion points. This means a clean domain like `microsoft.com` remains low risk, while `micr0soft-login-secure.com` can score high even without a feed match.

### false positives vs false negatives

False positives are possible for legitimate IDNs, security-related domains, or domains that happen to resemble brands. False negatives are possible when a malicious domain is new, uses subtle naming, or has not yet landed in public feeds. The project intentionally combines feed data with heuristics because either signal alone is incomplete.

### why combining threat-intel matches with heuristic analysis is valuable

Threat feeds provide high-confidence evidence of known malicious infrastructure. Heuristics provide earlier visibility into deceptive infrastructure that has not been published yet. Combining both improves practical analyst usefulness.

## 10. Setup Instructions

```bash
cd threat-intelligence-url-reputation-dashboard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 11. Running the Backend

```bash
cd threat-intelligence-url-reputation-dashboard
PYTHONPATH=backend uvicorn app.main:app --reload
```

The application starts on `http://127.0.0.1:8000/`.

## 12. Running the Frontend

The frontend is served by FastAPI from the `frontend/` directory. No separate frontend server is required.

Open:

- `http://127.0.0.1:8000/`

## 13. Updating Threat Feeds

From the UI:

- click `Update feeds`

From the API:

```bash
curl -X POST http://127.0.0.1:8000/update-feeds
```

## 14. Example Analysis Results

### `microsoft.com`

- no malicious feed match
- minimal heuristic suspicion
- expected verdict: `Safe` or `Low Risk`

### `rnicrosoft.com`

- likely no feed match if newly registered
- highlight `rn` because it can visually resemble `m`
- expected verdict: `Suspicious`

### `micr0soft-login-secure.com`

- may have no direct feed match
- highlight `0` and phishing keywords
- expected verdict: `Suspicious` or `High Risk`

### `xn--microsofft-abc.com`

- punycode flag
- decoded hostname displayed
- expected verdict depends on decoded content and brand similarity

## 15. Limitations

- public feeds are incomplete and can lag behind active campaigns
- the brand list is curated, not exhaustive
- SQLite is suitable for local use and demos, but larger deployments may prefer PostgreSQL
- heuristic detection can produce both false positives and false negatives
- public suffix extraction accuracy depends on the local `tldextract` data cache

## 16. Future Improvements

- asynchronous scheduled feed updates
- analyst notes and case tagging
- broader brand corpus and confusable-character dataset
- screenshot or WHOIS enrichment
- path and query-string phishing template analysis
- PostgreSQL support and background workers
- feed freshness alerts
- analyst export formats such as JSON and CSV reports

## 17. Resume-Ready Project Description

Built a dashboard-first threat-intelligence platform with FastAPI, SQLite, and a responsive web UI that aggregates public IOC feeds and performs URL/domain reputation analysis. Implemented feed collectors, normalized indicator storage, exact and CIDR-based matching, suspicious-domain heuristics for spoofing and typo-squatting, structured highlight generation, and a unified risk scoring engine for phishing and malware infrastructure analysis.
