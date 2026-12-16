from __future__ import annotations

from typing import List, Optional, Tuple
import ipaddress
import re

# ═══════════════════════════════════════════════════════════════
# HEADER PARSERS
# ═══════════════════════════════════════════════════════════════


_IP_RE       = re.compile(r'\b(\d{1,3}\.){3}\d{1,3}\b')
_IPv6_RE     = re.compile(r'(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}')
_RECEIVED_RE = re.compile(
    r'(?:from\s+(?P<from>[^\s;(]+)(?:\s+\((?P<from_paren>[^)]+)\))?'
    r'.*?)?by\s+(?P<by>[^\s;(]+)',
    re.IGNORECASE | re.DOTALL,
)
_DATE_IN_RECV = re.compile(r';\s*(.+)$', re.DOTALL)
_AUTH_PROTO   = re.compile(
    r'(spf|dkim|dmarc|arc)\s*=\s*'
    r'(pass|fail|softfail|neutral|none|permerror|temperror|hardfail|best_guess_pass)',
    re.IGNORECASE,
)


def _first_ip(text: str) -> Optional[str]:
    m = _IP_RE.search(text)
    if m:
        # Validate it is actually an IP address
        try:
            ipaddress.IPv4Address(m.group(0))
            return m.group(0)
        except ValueError:
            pass
    return None


def _is_private_ip(ip: str) -> bool:
    """Return True if ip is RFC-1918 / loopback / link-local."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _normalize_email(addr: str) -> str:
    """Lower-case, strip angle brackets and whitespace."""
    return addr.strip().strip("<>").lower()


def _domain_of(addr: str) -> str:
    """Extract domain from an e-mail address string."""
    addr = _normalize_email(addr)
    if "@" in addr:
        return addr.split("@", 1)[-1].strip().rstrip(">").lower()
    return ""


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
