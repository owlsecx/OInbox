from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List
import json
import sys

from .analyzer import HeaderAnalyzer
from .banner import banner
from .render import print_analysis
from .reports import save_batch_csv, save_json_report
from .session_state import _CFG
from .ui_primitives import now_str, ok, print_header

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


def cli_file(path: str, as_json: bool = False, quiet: bool = False) -> int:
    """Analyze a single file from the command line. Returns exit code."""
    fp = Path(path).expanduser()
    if not fp.is_file():
        print(f"[✘] File not found: {fp}", file=sys.stderr)
        return 1
    try:
        raw = fp.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        print(f"[✘] Cannot read file: {exc}", file=sys.stderr)
        return 1

    if "\n\n" in raw:
        raw = raw.split("\n\n", 1)[0]

    analyzer = HeaderAnalyzer(_CFG)
    result   = analyzer.analyze(raw)
    result["_file"] = fp.name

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
        except OSError:
            pass

    return 0 if result["risk_level"] not in ("CRITICAL", "HIGH") else 2


def cli_batch(folder: str, quiet: bool = False) -> int:
    """Batch analyze a folder and print CSV to stdout. Returns exit code."""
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
        try:
            raw = fp.read_text(encoding="utf-8", errors="ignore")
            if "\n\n" in raw:
                raw = raw.split("\n\n", 1)[0]
            r = analyzer.analyze(raw)
            r["_file"] = fp.name
        except Exception as exc:
            r = {"_file": fp.name, "risk_level": "ERROR",
                 "risk_score": 0, "summary": {}, "authentication": {},
                 "hop_path": [], "indicators": [], "timing": {}, "geoip": {},
                 "timestamp": now_str(), "error": str(exc)}
        results.append(r)
        if not quiet:
            print(f"  {fp.name[:50]:<52} {r.get('risk_level','?')}",
                  file=sys.stderr)

    try:
        cp = save_batch_csv(results, _CFG.output_dir)
        if not quiet:
            print(f"\n[✔] CSV → {cp}", file=sys.stderr)
    except OSError as exc:
        print(f"[✘] Export failed: {exc}", file=sys.stderr)

    counts = Counter(r.get("risk_level","?") for r in results)
    if not quiet:
        print(f"\n  Summary: {dict(counts)}", file=sys.stderr)

    high_risk = counts.get("CRITICAL", 0) + counts.get("HIGH", 0)
    return 2 if high_risk else 0

# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════
