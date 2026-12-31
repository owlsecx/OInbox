from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Sequence
import ipaddress
import re

from .config_model import OHeaderConfig
from .geoip import geoip_lookup
from .identity_constants import VERSION
from .lookalike import _BULK_MAILER_RE, _FREE_DOMAINS, detect_lookalike, extract_attachment_names
from .regex_parsers import _AUTH_PROTO, _DATE_IN_RECV, _RECEIVED_RE, _decode_words, _domain_of, _first_ip, _get_all, _get_first, _is_private_ip, _org_domain, _parse_folded_headers, _split_address
from .ui_primitives import now_str

# ═══════════════════════════════════════════════════════════════
# HEADER ANALYZER
# ═══════════════════════════════════════════════════════════════


_RISKY_ATTACH_RE = re.compile(
    r"\.(exe|scr|js|vbs|wsf|bat|cmd|ps1|jar|hta|lnk|iso|img|docm|xlsm|pptm)$",
    re.I,
)


class HeaderAnalyzer:
    """Stateless analyzer — create once, call analyze() multiple times."""

    def __init__(self, cfg: OHeaderConfig) -> None:
        self.cfg = cfg

    # ─────────────────────────────────────────────────────────
    def analyze(self, raw: str, attachments: Sequence[str] = ()) -> Dict[str, Any]:
        cfg     = self.cfg
        headers = _parse_folded_headers(raw)

        result: Dict[str, Any] = {
            "tool":           "OInbox",
            "version":        VERSION,
            "developer":      "khaled.s.haddad",
            "website":        "owlsec.org",
            "timestamp":      now_str(),
            "summary":        {},
            "authentication": {},
            "hop_path":       [],
            "timing":         {},
            "geoip":          {},
            "indicators":     [],
            "notes":          [],
            "risk_score":     0,
            "risk_level":     "LOW",
        }

        # ── Core headers ─────────────────────────────────────
        s = result["summary"]
        s["from"]             = _get_first(headers, "From")
        s["to"]               = _get_first(headers, "To")
        s["reply_to"]         = _get_first(headers, "Reply-To", "")
        s["subject"]          = _get_first(headers, "Subject")
        s["date"]             = _get_first(headers, "Date")
        s["message_id"]       = _get_first(headers, "Message-ID")
        s["x_mailer"]         = _get_first(headers, "X-Mailer", "")
        s["user_agent"]       = _get_first(headers, "User-Agent", "")
        s["x_originating_ip"] = _get_first(headers, "X-Originating-IP", "")
        s["return_path"]      = _get_first(headers, "Return-Path", "")
        s["x_spam_status"]    = _get_first(headers, "X-Spam-Status", "")
        s["mime_version"]     = _get_first(headers, "MIME-Version", "")
        s["content_type"]     = _get_first(headers, "Content-Type", "")

        for key in ("from", "to", "reply_to", "subject"):
            s[key] = _decode_words(s[key])

        # ── Authentication-Results ────────────────────────────
        auth_raw_list = _get_all(headers, "Authentication-Results")
        # Also honour ARC-Authentication-Results
        auth_raw_list += _get_all(headers, "ARC-Authentication-Results")
        auth_raw = " ".join(auth_raw_list)

        auth: Dict[str, str] = {}
        for proto, verdict in _AUTH_PROTO.findall(auth_raw):
            key = proto.upper()
            # keep the first (= most authoritative) occurrence
            if key not in auth:
                auth[key] = verdict.lower()
        # servers without Authentication-Results write Received-SPF
        spf_line = _get_first(headers, "Received-SPF", "").split(" ", 1)[0].lower().strip("();:")
        if "SPF" not in auth and spf_line in ("pass", "fail", "softfail", "neutral", "none", "permerror", "temperror"):
            auth["SPF"] = spf_line
        result["authentication"] = auth

        # ── Received hop path ─────────────────────────────────
        received_list = _get_all(headers, "Received")
        hops: List[Dict[str, Any]] = []
        prev_dt: Optional[datetime] = None

        for i, recv in enumerate(received_list):
            hop: Dict[str, Any] = {
                "hop":       len(received_list) - i,
                "raw":       recv[:300],
                "from":      "",
                "from_ip":   None,
                "by":        "",
                "by_ip":     None,
                "timestamp": "",
                "delay_s":   None,
                "private":   False,
            }
            m = _RECEIVED_RE.search(recv)
            if m:
                hop["from"] = (m.group("from") or "").strip()
                hop["by"]   = (m.group("by")   or "").strip()
                # the server that took the mail writes the address in brackets, after the
                # name the sender gave itself
                sender = recv[:m.start("by")] if m.group("from") else ""
                hop["from_ip"] = _first_ip(sender.partition(hop["from"])[2]) or _first_ip(hop["from"])
                hop["by_ip"]   = _first_ip(hop["by"])
                if hop["from_ip"]:
                    hop["private"] = _is_private_ip(hop["from_ip"])

            dm = _DATE_IN_RECV.search(recv)
            if dm:
                ts_raw = dm.group(1).strip()
                hop["timestamp"] = ts_raw[:80]
                try:
                    dt = parsedate_to_datetime(re.sub(r"\s*\([^)]*\)\s*$", "", ts_raw))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if prev_dt is not None:
                        delta = round((prev_dt - dt).total_seconds())
                        hop["delay_s"] = delta
                    prev_dt = dt
                except Exception:
                    pass

            hops.append(hop)

        result["hop_path"] = hops

        # Originating IP = the earliest public address; without one, the earliest hop
        if hops:
            first = next((h for h in reversed(hops) if h["from_ip"] and not h["private"]), hops[-1])
            s["originating_ip"]   = first["from_ip"] or first["from"] or "N/A"
            s["originating_host"] = first["from"] or "N/A"
        else:
            s["originating_ip"]   = "N/A"
            s["originating_host"] = "N/A"

        # ── Timing summary ────────────────────────────────────
        delays = [h["delay_s"] for h in hops if h["delay_s"] is not None]
        positive_delays = [d for d in delays if d >= 0]
        result["timing"] = {
            "hop_count":     len(hops),
            "total_delay_s": sum(positive_delays) if positive_delays else None,
            "max_delay_s":   max(delays) if delays else None,
            "min_delay_s":   min(delays) if delays else None,
            "delays":        delays,
        }

        # ── GeoIP ─────────────────────────────────────────────
        orig_ip = s.get("originating_ip", "N/A")
        if cfg.geoip_enabled and orig_ip not in ("N/A", ""):
            try:
                ipaddress.ip_address(orig_ip)   # validate before lookup
                if not _is_private_ip(orig_ip):
                    result["geoip"] = geoip_lookup(orig_ip)
                    if not result["geoip"]:
                        result["notes"].append(f"GeoIP: no answer for {orig_ip}")
            except ValueError:
                pass

        # ── Risk scoring & indicators ─────────────────────────
        score       = 0
        indicators: List[Dict[str, Any]] = []

        def add(level: str, desc: str, points: int) -> None:
            nonlocal score
            if points <= 0:                     # weight 0 switches an indicator off
                return
            score += points
            indicators.append({"level": level, "description": desc, "points": points})

        # SPF
        spf = auth.get("SPF", "none")
        if spf in ("fail", "hardfail"):
            add("HIGH",   "SPF FAIL — sender not authorized by domain",   cfg.w_spf_fail)
        elif spf == "softfail":
            add("MEDIUM", "SPF SOFTFAIL — weak policy (~all)",            cfg.w_spf_soft)
        elif spf == "none":
            add("LOW",    "No SPF result in the headers",                      (cfg.w_no_auth + 2) // 3)

        # DKIM
        dkim = auth.get("DKIM", "none")
        if dkim in ("fail", "permerror"):
            add("HIGH",   "DKIM FAIL — signature invalid or tampered",    cfg.w_dkim_fail)
        elif dkim == "none" and _get_first(headers, "DKIM-Signature", ""):
            result["notes"].append("There is a DKIM signature, but no server wrote down its result")
        elif dkim == "none":
            add("LOW",    "No DKIM signature or result in the headers",                    (cfg.w_no_auth + 2) // 3)

        # DMARC
        dmarc = auth.get("DMARC", "none")
        if dmarc == "fail":
            add("HIGH",   "DMARC FAIL — policy violation",                cfg.w_dmarc_fail)
        elif dmarc == "none":
            add("LOW",    "No DMARC result in the headers",                    (cfg.w_no_auth + 2) // 3)

        # Reply-To domain mismatch
        from_addr  = s.get("from", "")
        reply_addr = s.get("reply_to", "")
        if reply_addr:
            from_dom  = _domain_of(from_addr)
            reply_dom = _domain_of(reply_addr)
            if from_dom and reply_dom and _org_domain(from_dom) != _org_domain(reply_dom):
                add("HIGH",
                    f"Reply-To domain mismatch: FROM={from_dom}  REPLY-TO={reply_dom}",
                    cfg.w_reply_mismatch)

        # Return-Path / From domain mismatch
        rp = s.get("return_path", "")
        if rp and rp not in ("N/A", ""):
            fp_d = _domain_of(from_addr)
            rp_d = _domain_of(rp)
            # newsletters use a bounce address elsewhere; DMARC pass settles that
            if fp_d and rp_d and _org_domain(fp_d) != _org_domain(rp_d) and dmarc != "pass":
                add("MEDIUM",
                    f"Return-Path domain differs: {rp_d}  vs  {fp_d}",
                    cfg.w_return_path)

        # The domain that was authenticated is not the one shown as sender
        if dmarc != "pass":
            shown = _org_domain(_domain_of(from_addr))
            for proto, field in (("DKIM", r"header\.(?:d|i)=@?([\w.-]+)"), ("SPF", r"smtp\.(?:mailfrom|mail)=(?:[^\s;@]*@)?([\w.-]+)")):
                proven = [d.lower().rstrip(".") for d in re.findall(field, auth_raw)]
                if auth.get(proto) == "pass" and shown and proven and shown not in map(_org_domain, proven):
                    add("MEDIUM", f"{proto} was passed by {proven[0]}, not by the sender {shown}", cfg.w_return_path)

        # An address in the display name that is not the real one
        name, address = _split_address(_get_first(headers, "From", ""))
        for other in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", name):
            if _org_domain(other.lower().partition("@")[2]) != _org_domain(address.rpartition("@")[2]):
                add("HIGH", f"Display name shows {other}, the sender is {address}", cfg.w_reply_mismatch)
                break

        # Suspicious X-Mailer / User-Agent
        xm = (s.get("x_mailer", "") + " " + s.get("user_agent", "")).strip()
        if xm and _BULK_MAILER_RE.search(xm):
            label = s["x_mailer"] or s.get("user_agent", "")
            add("MEDIUM", f"Bulk/mass-mailer detected: {label[:80]}", cfg.w_x_mailer)

        # High hop count (>8 is unusual)
        hop_count = len(hops)
        if hop_count > 8:
            add("LOW", f"Unusual hop count: {hop_count}", cfg.w_high_hops)

        # Large transit delay (>1 hour between hops)
        max_delay = result["timing"]["max_delay_s"]
        if max_delay is not None and max_delay > 3600:
            add("LOW",
                f"Large transit delay detected: {max_delay // 60} min",
                cfg.w_large_delay)

        # Negative delay — clock skew / header injection
        neg_delays = [d for d in delays if d < -60]
        if neg_delays:
            add("MEDIUM",
                f"Negative hop delay(s) — possible header injection or clock skew: "
                f"{neg_delays[:3]}",
                10)

        # Free / disposable sender domain
        from_dom = _domain_of(from_addr)
        if from_dom in _FREE_DOMAINS:
            add("LOW", f"Sender uses free/public e-mail domain: {from_dom}", 5)

        # Missing Message-ID
        if s.get("message_id", "N/A") in ("N/A", ""):
            add("MEDIUM", "Missing Message-ID header — possible forgery", 10)

        # X-Spam-Status marked as Yes
        spam_status = s.get("x_spam_status", "").lower()
        if spam_status.startswith("yes"):
            add("HIGH", f"X-Spam-Status: {s['x_spam_status'][:60]}", 20)

        # lookalike / brand impersonation
        lookalikes = detect_lookalike(from_dom) if from_dom else []
        result["lookalikes"] = lookalikes
        for hit in lookalikes:
            add("HIGH",
                f"Possible brand impersonation: {from_dom} ≈ {hit['brand']} ({hit['reason']})",
                25)

        # ARC seal presence
        arc_seal = _get_all(headers, "ARC-Seal")
        arc_msg  = _get_all(headers, "ARC-Message-Signature")
        result["arc"] = {
            "seal_count": len(arc_seal),
            "ams_count":  len(arc_msg),
            "present":    bool(arc_seal or arc_msg),
        }
        if auth.get("ARC") == "fail":
            add("HIGH", "ARC authentication FAIL", 15)

        # risky attachment filenames
        att_names = list(dict.fromkeys([*attachments, *extract_attachment_names(headers)]))
        result["attachments"] = att_names
        for name in att_names:
            if _RISKY_ATTACH_RE.search(name):
                add("HIGH", f"Risky attachment: {name}", 20)
            elif name.lower().endswith((".zip", ".rar", ".7z", ".gz")):
                add("MEDIUM", f"Archive attachment filename: {name}", 8)

        result["indicators"] = indicators
        result["risk_score"]  = min(score, 100)
        result["risk_level"]  = (
            "CRITICAL" if score >= 80 else
            "HIGH"     if score >= 60 else
            "MEDIUM"   if score >= 40 else
            "LOW"
        )
        return result

# ═══════════════════════════════════════════════════════════════
#   DISPLAY
# ═══════════════════════════════════════════════════════════════
