from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIR = BASE_DIR / "frontend"
DATABASE_PATH = BASE_DIR / "threat_reputation.db"

FEED_DEFINITIONS = {
    "spamhaus_drop": {
        "name": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "description": "Known malicious or hijacked netblocks from Spamhaus.",
    },
    "openphish": {
        "name": "OpenPhish",
        "url": "https://openphish.com/feed.txt",
        "description": "Public phishing URL feed.",
    },
    "urlhaus": {
        "name": "URLHaus",
        "url": "https://urlhaus.abuse.ch/downloads/csv_online/",
        "description": "Malware distribution URL feed.",
    },
    "feodo_tracker": {
        "name": "Feodo Tracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "description": "Known botnet or malware C2 infrastructure IP feed.",
    },
    "demo_seed": {
        "name": "Demo Seed Data",
        "url": "local://demo-seed",
        "description": "Local demo indicators used to populate the dashboard for evaluation and screenshots.",
    },
}

PHISHING_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "signin",
    "password",
    "wallet",
    "support",
    "recovery",
    "alert",
]

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "work",
    "gq",
    "fit",
    "country",
    "support",
    "live",
    "rest",
}

KNOWN_BRANDS = [
    "microsoft",
    "paypal",
    "google",
    "apple",
    "amazon",
    "docusign",
    "outlook",
    "office365",
    "bankofamerica",
    "chase",
    "dropbox",
    "netflix",
    "coinbase",
    "facebook",
    "instagram",
    "linkedin",
]
