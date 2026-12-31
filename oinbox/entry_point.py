from __future__ import annotations

import sys

from .arg_parser import build_arg_parser
from .cli_mode import cli_batch, cli_file
from .colour_design_system import C, color
from .interrupt import single_interrupt
from .logging_setup import log
from .main_menu import main_menu
from .session_state import _CFG

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    single_interrupt()

    parser = build_arg_parser()
    args   = parser.parse_args()

    if args.geoip:
        _CFG.geoip_enabled = True
    if args.no_geoip:
        _CFG.geoip_enabled = False

    if (args.json or args.html) and not (args.file or args.batch):
        parser.error("--json and --html need --file or --batch")

    try:
        if args.file:
            sys.exit(cli_file(args.file, as_json=args.json, quiet=args.quiet, html_file=args.html or ""))
        if args.batch:
            sys.exit(cli_batch(args.batch, quiet=args.quiet, as_json=args.json, html_file=args.html or ""))
        main_menu()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
        sys.exit(130)
    except EOFError:
        print(color("\n\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
        sys.exit(0)
    except Exception as exc:
        print(color(f"\n  [✘] Fatal error: {exc}", C.RED), file=sys.stderr)
        log.exception("Unhandled exception")
        sys.exit(1)
