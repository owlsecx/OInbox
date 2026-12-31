from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List
import json
import sys

from .analyzer import HeaderAnalyzer
from .banner import banner
from .message import read_message
from .page import batch_page, message_page
from .render import print_analysis
from .reports import save_batch_csv, save_json_report, save_page
from .session_state import _CFG
from .ui_primitives import now_str, ok, print_header

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


def analyze_file(analyzer: HeaderAnalyzer, fp: Path) -> Dict[str, Any]:
    """Result of one file; what cannot be read becomes an entry with the reason."""
    try:
        raw, names = read_message(fp)
        r = analyzer.analyze(raw, names)
    except (OSError, ValueError) as exc:
        r = {"risk_level": "ERROR", "risk_score": 0, "summary": {}, "authentication": {},
             "hop_path": [], "indicators": [], "timing": {}, "geoip": {},
             "timestamp": now_str(), "error": getattr(exc, "strerror", None) or str(exc)}
    r["_file"] = fp.name
    return r


def cli_file(path: str, as_json: bool = False, quiet: bool = False, html_file: str = "") -> int:
    """Analyze a single file from the command line. Returns exit code."""
    fp = Path(path).expanduser()
    if not fp.is_file():
        print(f"[✘] File not found: {fp}", file=sys.stderr)
        return 1
    result = analyze_file(HeaderAnalyzer(_CFG), fp)
    if result["risk_level"] == "ERROR":
        print(f"[✘] {fp}: {result['error']}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if not quiet:
            banner()
        print_header(f"Analysis: {fp.name}")
        print_analysis(result)

    if _CFG.save_json and not as_json:
        try:
            p = save_json_report(result, _CFG.output_dir)
            ok(f"Saved JSON → {p}")
        except OSError as exc:
            print(f"[✘] JSON not saved: {exc}", file=sys.stderr)
            return 1
    if html_file and not _write_page(message_page(result), html_file):
        return 1

    return 0 if result["risk_level"] not in ("CRITICAL", "HIGH") else 2


def _write_page(page: str, path: str) -> bool:
    try:
        save_page(page, path=path)
    except OSError as exc:
        print(f"[✘] Page not saved: {exc}", file=sys.stderr)
        return False
    print(f"[✔] Page → {path}", file=sys.stderr)
    return True


def cli_batch(folder: str, quiet: bool = False, as_json: bool = False, html_file: str = "") -> int:
    """Batch analyze a folder, write a CSV. Returns exit code."""
    dp = Path(folder).expanduser()
    if not dp.is_dir():
        print(f"[✘] Directory not found: {dp}", file=sys.stderr)
        return 1

    exts  = (".eml", ".txt", ".msg")
    files = sorted(p for p in dp.iterdir()
                   if p.suffix.lower() in exts and p.is_file())
    if not files:
        print("[!] No .eml/.txt/.msg files found.", file=sys.stderr)
        return 1

    analyzer = HeaderAnalyzer(_CFG)
    results: List[Dict[str, Any]] = []

    for fp in files:
        r = analyze_file(analyzer, fp)
        results.append(r)
        if not quiet:
            print(f"  {fp.name[:50]:<52} {r.get('risk_level','?')}",
                  file=sys.stderr)
            if r.get("error"):
                print(f"      {r['error']}", file=sys.stderr)

    try:
        cp = save_batch_csv(results, _CFG.output_dir)
        if not quiet:
            print(f"\n[✔] CSV → {cp}", file=sys.stderr)
    except OSError as exc:
        print(f"[✘] Export failed: {exc}", file=sys.stderr)
        return 1
    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    if html_file and not _write_page(batch_page(results), html_file):
        return 1

    counts = Counter(r.get("risk_level","?") for r in results)
    if not quiet:
        print(f"\n  Summary: {dict(counts)}", file=sys.stderr)

    high_risk = counts.get("CRITICAL", 0) + counts.get("HIGH", 0)
    if high_risk:
        return 2
    return 1 if counts.get("ERROR") else 0

# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════
