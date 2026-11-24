"""Validazione email: sintassi e MX. Probe SMTP/catch-all: TODO (vedi docs/DESIGN.md)."""
from __future__ import annotations

import re

import dns.exception
import dns.resolver

_SYNTAX = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")


def valid_syntax(email: str) -> bool:
    return bool(_SYNTAX.match(email.lower()))


def has_mx(domain: str, timeout: float = 5.0) -> bool:
    try:
        dns.resolver.resolve(domain, "MX", lifetime=timeout)
        return True
    except (dns.exception.DNSException, OSError):
        return False
