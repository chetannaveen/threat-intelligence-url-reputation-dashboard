from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import tldextract

from ..utils.url_tools import canonicalize_url, ip_to_int


@dataclass
class ParsedInput:
    raw_input: str
    normalized_input: str
    input_type: str
    hostname: Optional[str]
    decoded_hostname: Optional[str]
    registered_domain: Optional[str]
    subdomain: Optional[str]
    path: Optional[str]
    ip_value: Optional[str]
    ip_integer: Optional[int]


def _decode_hostname(hostname: Optional[str]) -> Optional[str]:
    if not hostname:
        return None
    labels = []
    for label in hostname.split("."):
        try:
            labels.append(label.encode("ascii").decode("idna"))
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)


def parse_input(value: str) -> ParsedInput:
    raw = value.strip()
    if not raw:
        raise ValueError("Input cannot be empty.")

    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or raw).strip().lower()
    path = parsed.path or None
    normalized_input = canonicalize_url(candidate) if parsed.hostname else raw.lower()

    ip_value = None
    ip_integer = None
    input_type = "domain"
    try:
        ip_value = str(ipaddress.ip_address(hostname))
        ip_integer = ip_to_int(ip_value)
        input_type = "ip"
    except ValueError:
        if parsed.scheme and parsed.hostname:
            input_type = "url" if (parsed.path or parsed.query) else "domain"

    extracted = tldextract.extract(hostname)
    registered_domain = None
    subdomain = None
    if extracted.domain and extracted.suffix:
        registered_domain = f"{extracted.domain}.{extracted.suffix}"
        subdomain = extracted.subdomain or None
    elif input_type == "domain":
        registered_domain = hostname

    return ParsedInput(
        raw_input=raw,
        normalized_input=normalized_input if input_type == "url" else hostname,
        input_type=input_type,
        hostname=hostname,
        decoded_hostname=_decode_hostname(hostname),
        registered_domain=registered_domain,
        subdomain=subdomain,
        path=path,
        ip_value=ip_value,
        ip_integer=ip_integer,
    )
