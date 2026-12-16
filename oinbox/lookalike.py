from __future__ import annotations

import re

from .regex_parsers import _get_all

# ═══════════════════════════════════════════════════════════════
# LOOKALIKE / FREE-MAIL / ATTACHMENTS
# ═══════════════════════════════════════════════════════════════


_BULK_MAILER_RE = re.compile(
    r'(mass|bulk|blaster|sender|campaign|newsletter|mailchimp|sendinblue'
    r'|mailgun|constant.contact|phpmailer|pear|swiftmailer)',
    re.IGNORECASE,
)

# Free / throwaway domain list (expandable)
_FREE_DOMAINS = frozenset({
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "tutanota.com", "guerrillamail.com", "mailinator.com",
    "tempmail.com", "10minutemail.com", "yopmail.com", "sharklasers.com",
})



# ── Lookalike / homoglyph helpers — NEW v1.1 ─────────────────
_HOMOGLYPH_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
    "о": "o", "а": "a", "е": "e", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ј": "j",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v",
})

_BRAND_DOMAINS = frozenset({
    "paypal.com", "apple.com", "google.com", "microsoft.com", "amazon.com",
    "facebook.com", "instagram.com", "netflix.com", "bankofamerica.com",
    "wellsfargo.com", "chase.com", "linkedin.com", "github.com", "dropbox.com",
    "outlook.com", "office.com", "icloud.com", "whatsapp.com", "twitter.com",
    "x.com", "adobe.com", "docusign.com", "zoom.us",
})


def _normalize_lookalike(domain: str) -> str:
    d = domain.lower().translate(_HOMOGLYPH_MAP)
    d = d.replace("-", "").replace("_", "")
    return d


def detect_lookalike(domain: str) -> list:
    """Return brand lookalike hits for a sender domain (NEW v1.1)."""
    if not domain:
        return []
    hits = []
    norm = _normalize_lookalike(domain)
    for brand in _BRAND_DOMAINS:
        bnorm = _normalize_lookalike(brand)
        if domain.lower() == brand:
            continue
        # Exact normalized match or brand contained with extra chars
        if norm == bnorm:
            hits.append({"brand": brand, "reason": "homoglyph/normalized match"})
        elif bnorm in norm and abs(len(norm) - len(bnorm)) <= 4:
            hits.append({"brand": brand, "reason": "brand substring / typosquat pattern"})
        else:
            # Simple edit-distance-1 on registrable labels
            a = domain.lower().split(".")[0]
            b = brand.split(".")[0]
            if abs(len(a) - len(b)) <= 1 and len(b) >= 4:
                # hamming-ish
                diffs = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
                if diffs == 1:
                    hits.append({"brand": brand, "reason": "edit-distance-1 typosquat"})
    return hits


def extract_attachment_names(headers) -> list:
    """Pull attachment filenames from Content-Disposition / Type (NEW v1.1)."""
    names = []
    for key in ("Content-Disposition", "Content-Type"):
        for val in _get_all(headers, key):
            m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', val, re.I)
            if m:
                names.append(m.group(1).strip())
    return names
