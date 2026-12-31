from __future__ import annotations

import re

from .regex_parsers import _get_all, _org_domain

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



# ── Lookalike / homoglyph helpers ─────────────────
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


# names that belong to the brands themselves
_BRAND_OWN = frozenset({
    "googlemail.com", "facebookmail.com", "githubusercontent.com", "microsoftonline.com", "amazonses.com",
    "amazonaws.com", "applepay.com", "zoomgov.com", "office365.com", "microsoftemail.com",
    "docusign.net", "paypal-communication.com", "adobesign.com",
})


def _normalize_lookalike(label: str) -> str:
    if label.startswith("xn--"):
        try:
            label = label.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    d = label.lower().translate(_HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w")
    return d.replace("-", "").replace("_", "")


def _one_edit(a: str, b: str) -> bool:
    """One letter changed, added, missing, or two swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]]
    if len(a) > len(b):
        a, b = b, a
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


def detect_lookalike(domain: str) -> list:
    """Brands that a sender domain imitates."""
    domain = domain.lower().rstrip(".")
    org = _org_domain(domain)
    if not domain or org in _BRAND_DOMAINS or org in _BRAND_OWN:
        return []
    label = org.split(".")[0]
    hits = []
    for brand in sorted(_BRAND_DOMAINS):
        name = brand.split(".")[0]
        if domain.startswith(brand + ".") or f".{brand}." in domain:
            hits.append({"brand": brand, "reason": "brand domain used as a subdomain"})
        elif len(name) < 4 or label == name:    # the same name under another ending may be the brand's own
            continue
        elif _normalize_lookalike(label) == name:
            hits.append({"brand": brand, "reason": "look-alike characters"})
        elif len(name) >= 5 and re.search(rf"(?:^|-){name}(?:-|$)", label.translate(_HOMOGLYPH_MAP)):
            hits.append({"brand": brand, "reason": "brand name with an addition"})
        elif len(name) >= 6 and _one_edit(label, name):
            hits.append({"brand": brand, "reason": "one letter away"})
    return hits


def extract_attachment_names(headers) -> list:
    """Pull attachment filenames from Content-Disposition / Type."""
    names = []
    for key in ("Content-Disposition", "Content-Type"):
        for val in _get_all(headers, key):
            m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', val, re.I)
            if m:
                names.append(m.group(1).strip())
    return names
