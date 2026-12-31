from __future__ import annotations

from typing import Any, Dict

from .colour_design_system import C, color
from .ui_primitives import _plain, row, section, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


_RISK_COLOR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.ORANGE,
    "LOW":      C.GREEN,
}
_AUTH_COLOR = {
    "pass":          C.GREEN,
    "fail":          C.RED,
    "hardfail":      C.RED,
    "softfail":      C.ORANGE,
    "none":          C.DIM,
    "neutral":       C.DIM,
    "permerror":     C.RED,
    "temperror":     C.ORANGE,
    "best_guess_pass": C.YELLOW,
}


def print_analysis(result: Dict[str, Any]) -> None:
    risk  = result.get("risk_level", "LOW")
    score = result.get("risk_score", 0)
    rc    = _RISK_COLOR.get(risk, C.WHITE)
    s     = result.get("summary", {})

    # ── Summary ──────────────────────────────────────────────
    section("Summary")
    row("From",            s.get("from",   "N/A")[:70])
    row("To",              s.get("to",     "N/A")[:70])
    row("Subject",         s.get("subject","N/A")[:70])
    row("Date",            s.get("date",   "N/A")[:50])
    reply = s.get("reply_to", "")
    row("Reply-To",        reply[:70] if reply else "—",
        val_color=C.ORANGE if reply else C.DIM)
    rp = s.get("return_path", "")
    row("Return-Path",     rp[:70] if rp else "—", val_color=C.DIM)
    row("Originating IP",  s.get("originating_ip",   "N/A"), val_color=C.MAGENTA)
    row("Originating Host",s.get("originating_host", "N/A")[:50], val_color=C.DIM)
    xm = s.get("x_mailer", "") or s.get("user_agent", "")
    row("X-Mailer",        xm[:50] if xm else "—", val_color=C.DIM)
    row("Message-ID",      s.get("message_id","N/A")[:60], val_color=C.DIM)
    spam = s.get("x_spam_status","")
    if spam:
        sc = C.RED if spam.lower().startswith("yes") else C.GREEN
        row("X-Spam-Status", spam[:40], val_color=sc)

    # ── Authentication ────────────────────────────────────────
    section("Authentication")
    auth = result.get("authentication", {})
    if auth:
        for proto in ("SPF", "DKIM", "DMARC", "ARC"):
            verdict = auth.get(proto)
            if verdict:
                row(proto, verdict.upper(), val_color=_AUTH_COLOR.get(verdict, C.DIM))
    else:
        warn("No Authentication-Results header found.")

    names = result.get("attachments", [])
    if names:
        section("Attachments")
        for name in names[:20]:
            row("File", name[:90])

    # ── GeoIP ─────────────────────────────────────────────────
    geo = result.get("geoip", {})
    if geo:
        section("GeoIP — Originating IP")
        row("Country",  geo.get("country","?"))
        row("Region",   geo.get("region","?"))
        row("City",     geo.get("city","?"))
        row("ISP/Org",  geo.get("isp","?") or geo.get("org","?"))
        row("ASN",      geo.get("asn","?"), val_color=C.DIM)

    # ── Hop Path ──────────────────────────────────────────────
    section("Hop Path")
    hops = result.get("hop_path", [])
    if hops:
        for h in hops:
            priv  = color(" [PRIVATE]", C.DIM) if h.get("private") else ""
            ip_s  = (color(h["from_ip"], C.MAGENTA)
                     if h.get("from_ip") else color("?", C.DIM))
            by_s  = color(_plain(h.get("by", "?"))[:40], C.DIM)
            ds    = h.get("delay_s")
            delay_s = ""
            if ds is not None:
                dc = C.RED if ds < -60 else C.DIM
                delay_s = color(f"  {'+' if ds >= 0 else ''}{ds}s", dc)
            print("  " + color(f"  HOP {h['hop']:2d}", C.YELLOW) +
                  "  " + ip_s + priv +
                  color("  →  ", C.DIM) + by_s + delay_s)
    else:
        warn("No Received headers found.")

    timing = result.get("timing", {})
    if timing.get("total_delay_s") is not None:
        row("Total transit",
            f"{timing['total_delay_s']}s  ({timing.get('hop_count',0)} hops)")
    if timing.get("max_delay_s") is not None:
        row("Max single hop", f"{timing['max_delay_s']}s", val_color=C.DIM)

    # ── Risk Assessment ───────────────────────────────────────
    section("Risk Assessment")
    row("Score", f"{score}/100", val_color=rc)
    row("Level", risk, val_color=rc)
    for note in result.get("notes", []):
        warn(note)

    indicators = result.get("indicators", [])
    if indicators:
        print()
        for ind in sorted(indicators, key=lambda x: -x["points"]):
            lc = _RISK_COLOR.get(ind["level"], C.WHITE)
            print("  " + color(f"  [{ind['level']:8s}]", lc) +
                  "  " + color(f"+{ind['points']:2d}pt", C.DIM) +
                  "  " + color(_plain(ind["description"]), C.WHITE))

# ═══════════════════════════════════════════════════════════════
#   EXPORT
# ═══════════════════════════════════════════════════════════════
