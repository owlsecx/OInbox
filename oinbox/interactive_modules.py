from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional
import ipaddress
import json

from .analyzer import HeaderAnalyzer
from .banner import banner
from .colour_design_system import C, color
from .config_model import CONFIG_PATH
from .geoip import geoip_lookup
from .logging_setup import log
from .regex_parsers import _is_private_ip
from .render import _RISK_COLOR, print_analysis
from .reports import save_batch_csv, save_json_report
from .session_state import _CFG
from .ui_primitives import _prompt, _prompt_bool, _prompt_int, clear, err, nfo, now_str, ok, print_header, row, section, warn
from . import session_state as state

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


def _run_analysis(raw: str, source_label: str = "") -> Optional[Dict[str, Any]]:
    """Parse, analyze, display, and optionally save."""
    raw = raw.strip()
    if not raw:
        err("No header content provided."); return None

    analyzer = HeaderAnalyzer(_CFG)
    result   = analyzer.analyze(raw)
    if source_label:
        result["_file"] = source_label
    state._LAST_RESULT = result

    print_header("Analysis Result")
    print_analysis(result)

    if _CFG.save_json:
        try:
            p = save_json_report(result, _CFG.output_dir)
            ok(f"Saved JSON → {p}")
        except OSError:
            pass
    return result


def module_analyze_paste() -> None:
    clear(); banner()
    print_header("Analyze — Paste Headers")
    print()
    nfo("Paste raw email headers below.")
    nfo("Enter a line with only '---' (three dashes) when done.")
    nfo("Tip: you can also paste an entire .eml file — the body is ignored.")
    print()

    lines: List[str] = []
    while True:
        try:
            line = input(color("  > ", C.DIM))
        except EOFError:
            break
        if line.strip() == "---":
            break
        lines.append(line)

    raw = "\n".join(lines)
    # strip body if full .eml pasted
    if "\n\n" in raw:
        raw = raw.split("\n\n", 1)[0]

    _run_analysis(raw, "paste")


def module_analyze_file() -> None:
    clear(); banner()
    print_header("Analyze — From File")
    print()

    path = _prompt("Path to .eml or .txt file")
    if not path:
        err("No path provided."); return
    fp = Path(path).expanduser()
    if not fp.is_file():
        err(f"File not found: {fp}"); return

    try:
        raw = fp.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        err(f"Cannot read file: {exc}"); return

    if "\n\n" in raw:
        raw = raw.split("\n\n", 1)[0]

    _run_analysis(raw, fp.name)


def module_batch_analyze() -> None:
    clear(); banner()
    print_header("Batch Analyze — Folder")
    print()

    folder = _prompt("Folder path containing .eml / .txt files")
    if not folder:
        err("No path provided."); return
    dp = Path(folder).expanduser()
    if not dp.is_dir():
        err(f"Directory not found: {dp}"); return

    exts  = (".eml", ".txt", ".msg")
    files = sorted(p for p in dp.iterdir()
                   if p.suffix.lower() in exts and p.is_file())
    if not files:
        warn("No .eml / .txt / .msg files found."); return

    nfo(f"Found {len(files)} file(s)  •  processing…")
    print()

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
            log.warning("Error processing %s: %s", fp.name, exc)
            r = {
                "_file": fp.name, "risk_level": "ERROR",
                "risk_score": 0, "summary": {}, "authentication": {},
                "hop_path": [], "indicators": [], "timing": {}, "geoip": {},
                "timestamp": now_str(), "error": str(exc),
            }
        results.append(r)

        risk = r.get("risk_level", "?")
        rc   = _RISK_COLOR.get(risk, C.WHITE)
        print("  " + color("│", C.YELLOW) + "  " +
              color(fp.name[:44].ljust(46), C.WHITE) +
              color(risk, rc))

    state._LAST_RESULT = {"batch": results}

    # Summary table
    section("Batch Summary")
    counts = Counter(r.get("risk_level", "?") for r in results)
    for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "ERROR"):
        if counts.get(lvl, 0):
            rc = _RISK_COLOR.get(lvl, C.DIM)
            row(lvl, counts[lvl], val_color=rc)
    row("Total", len(results), val_color=C.WHITE)
    print()

    try:
        cp = save_batch_csv(results, _CFG.output_dir)
        ok(f"CSV → {cp}")
        if _CFG.save_json:
            for r in results:
                save_json_report(r, _CFG.output_dir)
            ok(f"JSON reports → {_CFG.output_dir}/")
    except OSError:
        pass


def module_last_results() -> None:
    clear(); banner()
    print_header("Last Results")
    print()

    if state._LAST_RESULT is None:
        warn("No results yet — run an analysis first."); return

    if "batch" in state._LAST_RESULT:
        for r in state._LAST_RESULT["batch"]:
            risk = r.get("risk_level", "?")
            rc   = _RISK_COLOR.get(risk, C.WHITE)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(r.get("_file", "?")[:44].ljust(46), C.WHITE) +
                  color(risk, rc) +
                  color(f"  score={r.get('risk_score', 0)}", C.DIM))
    else:
        print_analysis(state._LAST_RESULT)

    print()
    if _prompt_bool("Print raw JSON?"):
        print()
        print(color(json.dumps(state._LAST_RESULT, indent=2, ensure_ascii=False)[:6000], C.DIM))


def module_export() -> None:
    clear(); banner()
    print_header("Export Report")
    print()

    if state._LAST_RESULT is None:
        warn("No results — run an analysis first."); return

    try:
        if "batch" in state._LAST_RESULT:
            cp = save_batch_csv(state._LAST_RESULT["batch"], _CFG.output_dir)
            ok(f"CSV saved → {cp}")
        else:
            p = save_json_report(state._LAST_RESULT, _CFG.output_dir)
            ok(f"JSON saved → {p}")
    except OSError as exc:
        err(f"Export failed: {exc}")


def module_geoip() -> None:
    clear(); banner()
    print_header("GeoIP Lookup")
    print()

    ip_raw = _prompt("Enter IP address")
    if not ip_raw:
        err("No IP provided."); return
    try:
        ipaddress.ip_address(ip_raw)
    except ValueError:
        err(f"Invalid IP address: {ip_raw}"); return

    if _is_private_ip(ip_raw):
        warn("Private/loopback IP — no GeoIP data available."); return

    nfo("Querying ip-api.com …")
    geo = geoip_lookup(ip_raw)
    if not geo:
        err("GeoIP lookup failed or returned no data."); return

    section("GeoIP Result")
    for k, v in geo.items():
        row(k.capitalize(), v)


def module_settings() -> None:
    clear(); banner()
    print_header("Settings")
    print()
    cfg = _CFG

    section("Output")
    row("Directory",    cfg.output_dir)
    row("Save JSON",    cfg.save_json)
    row("GeoIP lookup", cfg.geoip_enabled)
    row("Config file",  str(CONFIG_PATH))

    section("Risk Scoring Weights")
    row("SPF fail",           cfg.w_spf_fail)
    row("DKIM fail",          cfg.w_dkim_fail)
    row("DMARC fail",         cfg.w_dmarc_fail)
    row("SPF softfail",       cfg.w_spf_soft)
    row("No auth record",     cfg.w_no_auth)
    row("Reply-To mismatch",  cfg.w_reply_mismatch)
    row("Return-Path diff",   cfg.w_return_path)
    row("Suspicious mailer",  cfg.w_x_mailer)
    row("High hop count",     cfg.w_high_hops)
    row("Large delay",        cfg.w_large_delay)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    section("Output")
    cfg.output_dir     = _prompt("Output directory",           cfg.output_dir)
    cfg.save_json      = _prompt_bool("Save JSON after analysis?", cfg.save_json)
    cfg.geoip_enabled  = _prompt_bool("Enable GeoIP lookups?",     cfg.geoip_enabled)

    section("Risk Weights  (0 = disable indicator)")
    cfg.w_spf_fail       = _prompt_int("SPF fail weight",           cfg.w_spf_fail)
    cfg.w_dkim_fail      = _prompt_int("DKIM fail weight",          cfg.w_dkim_fail)
    cfg.w_dmarc_fail     = _prompt_int("DMARC fail weight",         cfg.w_dmarc_fail)
    cfg.w_spf_soft       = _prompt_int("SPF softfail weight",       cfg.w_spf_soft)
    cfg.w_no_auth        = _prompt_int("No auth record weight",     cfg.w_no_auth)
    cfg.w_reply_mismatch = _prompt_int("Reply-To mismatch weight",  cfg.w_reply_mismatch)
    cfg.w_return_path    = _prompt_int("Return-Path mismatch",      cfg.w_return_path)
    cfg.w_x_mailer       = _prompt_int("Suspicious mailer weight",  cfg.w_x_mailer)
    cfg.w_high_hops      = _prompt_int("High hop count weight",     cfg.w_high_hops)
    cfg.w_large_delay    = _prompt_int("Large delay weight",        cfg.w_large_delay)
    print()
    ok("Settings updated.")
    cfg.save()

# ═══════════════════════════════════════════════════════════════
#   CLI — non-interactive mode
# ═══════════════════════════════════════════════════════════════
