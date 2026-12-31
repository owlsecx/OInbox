from __future__ import annotations

from typing import Any, Dict, List
import csv
import json
import os
import re

from .ui_primitives import err, ts_compact

# ═══════════════════════════════════════════════════════════════
# REPORTS (JSON / CSV)
# ═══════════════════════════════════════════════════════════════


def _ensure_dir(out_dir: str) -> None:
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as exc:
        err(f"Cannot create output directory '{out_dir}': {exc}")
        raise


def _free_path(out_dir: str, base: str, ending: str, source: str = "") -> str:
    """A name that is not taken: several reports are written within one second."""
    stem = re.sub(r"[^\w.-]+", "_", os.path.splitext(source)[0])[:60].strip("._")
    base = os.path.join(out_dir, base + (f"_{stem}" if stem else ""))
    path, n = base + ending, 1
    while os.path.exists(path):
        n += 1
        path = f"{base}_{n}{ending}"
    return path


def save_page(page: str, out_dir: str = "", path: str = "") -> str:
    if not path:
        _ensure_dir(out_dir)
        path = _free_path(out_dir, f"oheader_{ts_compact()}", ".html")
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(page)
    return path


def save_json_report(result: Dict[str, Any], out_dir: str) -> str:
    _ensure_dir(out_dir)
    path = _free_path(out_dir, f"oheader_{ts_compact()}", ".json", result.get("_file", ""))
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    return path


def save_batch_csv(results: List[Dict[str, Any]], out_dir: str) -> str:
    _ensure_dir(out_dir)
    path   = _free_path(out_dir, f"oheader_batch_{ts_compact()}", ".csv")
    fields = [
        "file", "risk_level", "risk_score",
        "from", "subject", "originating_ip",
        "spf", "dkim", "dmarc",
        "hop_count", "geoip_country", "timestamp",
    ]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in results:
            s    = r.get("summary", {})
            auth = r.get("authentication", {})
            geo  = r.get("geoip", {})
            w.writerow({
                "file":           r.get("_file", ""),
                "risk_level":     r.get("risk_level", ""),
                "risk_score":     r.get("risk_score", ""),
                "from":           s.get("from", ""),
                "subject":        s.get("subject", ""),
                "originating_ip": s.get("originating_ip", ""),
                "spf":            auth.get("SPF", ""),
                "dkim":           auth.get("DKIM", ""),
                "dmarc":          auth.get("DMARC", ""),
                "hop_count":      r.get("timing", {}).get("hop_count", ""),
                "geoip_country":  geo.get("country", ""),
                "timestamp":      r.get("timestamp", ""),
            })
    return path

# ═══════════════════════════════════════════════════════════════
#   INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════
