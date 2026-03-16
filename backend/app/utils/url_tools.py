from __future__ import annotations

import ipaddress
from typing import Optional, Tuple
from urllib.parse import urlparse, urlunparse


def to_network_range(value: str) -> Tuple[Optional[int], Optional[int]]:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None, None
    return int(network.network_address), int(network.broadcast_address)


def ip_to_int(value: str) -> Optional[int]:
    try:
        return int(ipaddress.ip_address(value))
    except ValueError:
        return None


def canonicalize_url(value: str) -> str:
    parsed = urlparse(value)
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return value.strip().lower()
    path = parsed.path or "/"
    return urlunparse((parsed.scheme.lower() or "https", hostname, path, "", parsed.query, ""))
