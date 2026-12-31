from __future__ import annotations

from .identity_constants import VERSION
from typing import Dict
import json
import urllib.request

from .logging_setup import log

# ═══════════════════════════════════════════════════════════════
# GEOIP
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════
#   GEOIP
# ═══════════════════════════════════════════════════════════════

def geoip_lookup(ip: str, timeout: int = 4) -> Dict[str, str]:
    """Query ip-api.com (free, no key required) for GeoIP data."""
    result: Dict[str, str] = {}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,org,isp,as"
        req = urllib.request.Request(url, headers={"User-Agent": f"OInbox/{VERSION}"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            result = {
                "country": data.get("country", ""),
                "region":  data.get("regionName", ""),
                "city":    data.get("city", ""),
                "org":     data.get("org", ""),
                "isp":     data.get("isp", ""),
                "asn":     data.get("as", ""),
            }
    except Exception as exc:
        log.debug("GeoIP lookup failed for %s: %s", ip, exc)
    return result

# ═══════════════════════════════════════════════════════════════
#   HEADER PARSER
# ═══════════════════════════════════════════════════════════════
