from __future__ import annotations

from typing import Any, Dict, List

from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import VERSION, __author__, __website__
from .ui_primitives import now_str


def _chip(level: str) -> Any:
    return (html_chip(level, "high" if level == "ERROR" else level.lower()), "")


def message_page(result: Dict[str, Any]) -> str:
    """One message as a self-contained page; every text is escaped."""
    s, timing = result["summary"], result["timing"]
    found = sorted(result["indicators"], key=lambda i: -i["points"])
    auth = result["authentication"]
    body = html_tiles([("Risk", result["risk_level"], f"{result['risk_score']}/100"), ("Indicators", str(len(found)), ""),
                       *((p, auth.get(p, "none"), "") for p in ("SPF", "DKIM", "DMARC")), ("Hops", str(timing["hop_count"]), "")])
    if found:
        body += "<h2>Indicators</h2>" + html_table(["Level", "Points", "What"], [[_chip(i["level"]), i["points"], i["description"]] for i in found])
    labels = [("From", "from"), ("To", "to"), ("Subject", "subject"), ("Date", "date"), ("Reply-To", "reply_to"), ("Return-Path", "return_path"),
              ("Message-ID", "message_id"), ("Mailer", "x_mailer"), ("First public address", "originating_ip"), ("Its name", "originating_host")]
    body += "<h2>Message</h2>" + html_table(["Field", "Value"], [[a, s.get(b) or "—"] for a, b in labels])
    if result["attachments"]:
        body += "<h2>Attachments</h2>" + html_table(["Name"], [[n] for n in result["attachments"]])
    if result["hop_path"]:
        body += "<h2>Way of the message</h2>" + html_table(
            ["Hop", "From", "Address", "By", "Time", "Delay (s)"],
            [[h["hop"], h["from"], h["from_ip"] or "?", h["by"], h["timestamp"], "" if h["delay_s"] is None else h["delay_s"]] for h in result["hop_path"]])
    if result["geoip"]:
        body += "<h2>GeoIP</h2>" + html_table(["Field", "Value"], [[k, v] for k, v in result["geoip"].items()])
    if result["notes"]:
        body += "<h2>Notes</h2>" + html_table(["Note"], [[n] for n in result["notes"]])
    return html_page("OInbox", VERSION, f"{__author__} · {__website__}", "Mail header analysis",
                     [("File", result.get("_file", "")), ("Time", result["timestamp"])], body)


def batch_page(results: List[Dict[str, Any]]) -> str:
    count = {k: sum(r["risk_level"] == k for r in results) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "ERROR")}
    rows = []
    for r in sorted(results, key=lambda r: -r["risk_score"]):
        why = r.get("error") or "; ".join(i["description"] for i in sorted(r["indicators"], key=lambda i: -i["points"])[:4])
        rows.append([_chip(r["risk_level"]), r["risk_score"], r["_file"], r["summary"].get("from", ""), r["summary"].get("subject", ""), why])
    body = (html_tiles([("Messages", str(len(results)), ""), *((k.capitalize(), str(v), "") for k, v in count.items())])
            + "<h2>Messages</h2>" + html_search("Filter by file, sender, subject…")
            + html_table(["Risk", "Score", "File", "From", "Subject", "Why"], rows, True))
    return html_page("OInbox", VERSION, f"{__author__} · {__website__}", "Mail folder", [("Time", now_str())], body)
