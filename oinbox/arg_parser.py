from __future__ import annotations

import argparse

from .identity_constants import VERSION

# ═══════════════════════════════════════════════════════════════
# ARGUMENT PARSER
# ═══════════════════════════════════════════════════════════════


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OInbox",
        description="OInbox — Phishing Email Header Analyzer  (owlsec.org)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  OInbox                          # launch interactive TUI
  OInbox --file suspicious.eml    # analyze single file
  OInbox --file header.txt --json # output JSON to stdout
  OInbox --batch /mail/inbox/     # batch analyze folder
  OInbox --file msg.eml --quiet   # minimal output (CI use)
        """,
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("--file",     metavar="PATH",
                   help="Analyze a single .eml / .txt file non-interactively")
    src.add_argument("--batch",    metavar="DIR",
                   help="Batch-analyze all .eml / .txt files in a folder")
    p.add_argument("--json",     action="store_true",
                   help="Output raw JSON")
    p.add_argument("--html",     metavar="FILE",
                   help="Also save the result as one self-contained page")
    p.add_argument("--no-color", action="store_true",
                   help="Disable ANSI color codes")
    p.add_argument("--quiet",    action="store_true",
                   help="Suppress banner and progress messages")
    p.add_argument("--geoip",    action="store_true",
                   help="Enable online GeoIP lookup (disabled by default)")
    p.add_argument("--no-geoip", action="store_true",
                   help="Force-disable GeoIP (default)")
    p.add_argument("--version",  action="version", version=f"OInbox {VERSION}")
    return p
