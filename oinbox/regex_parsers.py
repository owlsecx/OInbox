from __future__ import annotations

from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.utils import parseaddr
from typing import List, Optional, Tuple
import ipaddress
import re

# ═══════════════════════════════════════════════════════════════
# HEADER PARSERS
# ═══════════════════════════════════════════════════════════════


_ANY_IP_RE   = re.compile(r'(?i)(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![\w:])')
_RECEIVED_RE = re.compile(
    r'(?:from\s+(?P<from>[^\s;(]+)(?:\s+\((?P<from_paren>[^)]+)\))?'
    r'.*?)?by\s+(?P<by>[^\s;(]+)',
    re.IGNORECASE | re.DOTALL,
)
_DATE_IN_RECV = re.compile(r';\s*(.+)$', re.DOTALL)
_AUTH_PROTO   = re.compile(
    r'(?<![\w.-])(spf|dkim|dmarc|arc)\s*=\s*'
    r'(pass|fail|softfail|neutral|none|permerror|temperror|hardfail|best_guess_pass)',
    re.IGNORECASE,
)


def _first_ip(text: str) -> Optional[str]:
    """The first real IPv4 or IPv6 address in a text."""
    for m in _ANY_IP_RE.finditer(text):
        try:
            return str(ipaddress.ip_address(m.group(0)))
        except ValueError:
            continue
    return None


def _is_private_ip(ip: str) -> bool:
    """Return True if ip is RFC-1918 / loopback / link-local."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False




def _domain_of(addr: str) -> str:
    """Domain of the real address, not of one written into the display name."""
    return _split_address(addr)[1].rpartition("@")[2].strip().rstrip(".").lower()


def _split_address(value: str) -> Tuple[str, str]:
    """(display name, address) of a From / Reply-To / Return-Path value."""
    name, address = parseaddr(value)
    if "@" not in address:                      # odd quoting: the address stands in the last <…>
        found = re.findall(r"<([^<>\s]+@[^<>\s]+)>", value) or re.findall(r"[^<>\s\"',;]+@[^<>\s\"',;]+", value)
        address = found[-1] if found else ""
    return _decode_words(name), address.lower()


def _decode_words(value: str) -> str:
    """=?utf-8?B?…?= as readable text."""
    if "=?" not in value:
        return value
    try:
        return str(make_header(decode_header(value)))
    except (ValueError, LookupError, HeaderParseError):
        return value


_TWO_LEVEL = re.compile(r"\.(?:co|com|net|org|gov|ac|edu|gob|or|ne|go)\.[a-z]{2}$")


def _org_domain(domain: str) -> str:
    """mail.shop.example.co.uk -> example.co.uk"""
    return ".".join(domain.split(".")[-(3 if _TWO_LEVEL.search(domain) else 2):])


def _parse_folded_headers(raw: str) -> List[Tuple[str, str]]:
    """Unfold RFC 2822 folded headers → list of (name, value) tuples."""
    lines   = raw.splitlines()
    headers: List[Tuple[str, str]] = []
    current_name  = ""
    current_value = ""

    for line in lines:
        if not line:
            # blank line = end of headers per RFC 2822
            break
        if line[0] in (" ", "\t") and current_name:
            # continuation / folded line
            current_value += " " + line.strip()
        elif ":" in line:
            if current_name:
                headers.append((current_name, current_value.strip()))
            idx           = line.index(":")
            current_name  = line[:idx].strip()
            current_value = line[idx + 1:]
        else:
            # malformed line — treat as continuation if we have a header open
            if current_name:
                current_value += " " + line.strip()
    if current_name:
        headers.append((current_name, current_value.strip()))
    return headers


def _get_all(headers: List[Tuple[str, str]], name: str) -> List[str]:
    name_l = name.lower()
    return [v for k, v in headers if k.lower() == name_l]


def _get_first(headers: List[Tuple[str, str]], name: str,
               default: str = "N/A") -> str:
    vals = _get_all(headers, name)
    return vals[0] if vals else default


# ═══════════════════════════════════════════════════════════════
#   ANALYZER
# ═══════════════════════════════════════════════════════════════

# Suspicious bulk-mailer keywords in X-Mailer
