from __future__ import annotations

from .colour_design_system import C, color
from .identity_constants import VERSION

# ═══════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════


def banner() -> None:
    print(color(r"""
  ██████╗ ██╗███╗   ██╗██████╗  ██████╗ ██╗  ██╗
 ██╔═══██╗██║████╗  ██║██╔══██╗██╔═══██╗╚██╗██╔╝
 ██║   ██║██║██╔██╗ ██║██████╔╝██║   ██║ ╚███╔╝
 ██║   ██║██║██║╚██╗██║██╔══██╗██║   ██║ ██╔██╗
 ╚██████╔╝██║██║ ╚████║██████╔╝╚██████╔╝██╔╝ ██╗
  ╚═════╝ ╚═╝╚═╝  ╚═══╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝
""", C.CYAN))
    print(color(f"        Phishing Email Header Analyzer  {VERSION}", C.MAGENTA))
    print(color("        SPF · DKIM · DMARC · Hop Path · Risk Score · GeoIP", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN))
    print(color("─" * 62, C.CYAN))
    print()
