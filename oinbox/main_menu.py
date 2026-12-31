from __future__ import annotations

import sys

from .banner import banner
from .colour_design_system import C, color
from .help_text import show_help
from .interactive_modules import module_analyze_file, module_analyze_paste, module_batch_analyze, module_export, module_geoip, module_last_results, module_settings
from .ui_primitives import clear, err, now_str, pause

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


def main_menu() -> None:
    items = [
        ("1", "Analyze Paste   ", "Paste raw headers interactively",    C.GREEN),
        ("2", "Analyze File    ", "Load .eml / .txt header file",       C.CYAN),
        ("3", "Batch Analyze   ", "Analyze folder of .eml files",       C.YELLOW),
        ("4", "Last Results    ", "View last analysis output",           C.MAGENTA),
        ("5", "Export          ", "Save report as JSON / CSV + HTML",           C.BLUE),
        ("6", "Settings        ", "Output dir, GeoIP, risk weights",    C.ORANGE),
        ("7", "GeoIP Lookup    ", "Resolve an IP to country/org",        C.CYAN),
    ]

    while True:
        clear()
        banner()
        print(color("  " + now_str(), C.DIM))
        print()

        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help          ", C.WHITE) +
              color("─ Risk levels, auth results, output files", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 62, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "0"

        if   choice == "0":
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)
        elif choice == "H": clear(); banner(); show_help(); pause()
        elif choice == "1": module_analyze_paste();  pause()
        elif choice == "2": module_analyze_file();   pause()
        elif choice == "3": module_batch_analyze();  pause()
        elif choice == "4": module_last_results();   pause()
        elif choice == "5": module_export();         pause()
        elif choice == "6": module_settings();       pause()
        elif choice == "7": module_geoip();          pause()
        else:
            err(f"Invalid option: '{choice}'"); pause()
