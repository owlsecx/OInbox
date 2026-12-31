from __future__ import annotations

import os
import re
import sys
from typing import Any

# ═══════════════════════════════════════════════════════════════
# COLORS
# ═══════════════════════════════════════════════════════════════


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"

    @classmethod
    def disable(cls) -> None:
        """Strip all color codes (useful for piped output or --no-color)."""
        for attr in ("RED","GREEN","YELLOW","CYAN","WHITE","BOLD",
                     "RESET","MAGENTA","BLUE","DIM","ORANGE"):
            setattr(cls, attr, "")

if not sys.stdout.isatty() or os.environ.get("NO_COLOR") or "--no-color" in sys.argv:
    C.disable()

_ANSI_STRIP = re.compile(r'\033\[[0-9;]*m')

def color(text: Any, clr: str) -> str:
    return clr + str(text) + C.RESET

def strip_ansi(text: str) -> str:
    return _ANSI_STRIP.sub("", text)
