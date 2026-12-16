from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
import os

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# UI PRIMITIVES
# ═══════════════════════════════════════════════════════════════


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")

def pause() -> None:
    try:
        input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass

def print_header(title: str) -> None:
    print()
    print(color("─" * 62, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 62, C.CYAN))

def section(title: str) -> None:
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: Any, width: int = 24, val_color: Optional[str] = None) -> None:
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str) -> None:
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str) -> None:
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))

def warn(msg: str) -> None:
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))

def nfo(msg: str) -> None:
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(color("  [»] ", C.YELLOW) +
                    color(f"{label}{hint}: ", C.WHITE)).strip()
    except EOFError:
        return default
    return val if val else default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except EOFError:
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")

def _prompt_int(label: str, default: int) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(0, int(raw))
    except ValueError:
        return default

# ═══════════════════════════════════════════════════════════════
#   CONFIG
# ═══════════════════════════════════════════════════════════════
