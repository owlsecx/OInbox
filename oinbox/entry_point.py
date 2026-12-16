from __future__ import annotations

from typing import Any
import signal
import sys

from .arg_parser import build_arg_parser
from .cli_mode import cli_batch, cli_file
from .colour_design_system import C, color
from .logging_setup import log
from .main_menu import main_menu
from .session_state import _CFG

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def _sigint_handler(sig: int, frame: Any) -> None:
    print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGINT, _sigint_handler)

    parser = build_arg_parser()
    args   = parser.parse_args()

    if args.no_color:
        C.disable()

    if args.geoip:
        _CFG.geoip_enabled = True
    if args.no_geoip:
        _CFG.geoip_enabled = False

    if args.file:
        sys.exit(cli_file(args.file, as_json=args.json, quiet=args.quiet))

    if args.batch:
        sys.exit(cli_batch(args.batch, quiet=args.quiet))

    # Interactive TUI
    try:
        main_menu()
    except SystemExit:
        raise
    except Exception as exc:
        print(color(f"\n  [✘] Fatal error: {exc}", C.RED), file=sys.stderr)
        log.exception("Unhandled exception")
        sys.exit(1)
