from __future__ import annotations

from .colour_design_system import C, color, strip_ansi

# ═══════════════════════════════════════════════════════════════
# HELP
# ═══════════════════════════════════════════════════════════════


def show_help() -> None:
    print()
    print(color("╔" + "═" * 60 + "╗", C.CYAN))
    print(color("║", C.CYAN) +
          color("         OInbox — Help & Usage                      ", C.BOLD + C.WHITE) +
          color("║", C.CYAN))
    print(color("╠" + "═" * 60 + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "Forensic analysis of suspicious email headers.",
            "Detects spoofing, auth failures & unusual routing.",
        ]),
        ("MODES", [
            "[1] Analyze Paste   — paste raw headers interactively",
            "[2] Analyze File    — load headers from .eml / .txt",
            "[3] Batch Analyze   — analyze folder of .eml files",
            "[4] Last Results    — view last analysis output",
            "[5] Export          — save report as JSON / CSV",
            "[6] Settings        — output path, scoring weights",
            "[7] GeoIP Lookup    — resolve IP to country/org",
        ]),
        ("CLI FLAGS", [
            "--file PATH     analyze a single file non-interactively",
            "--batch DIR     analyze a whole folder, print CSV",
            "--json          output raw JSON",
            "--html FILE     also save one self-contained page",
            "--geoip         ask ip-api.com about the first public address",
            "--no-color      disable ANSI colors",
            "--quiet         suppress banner and progress",
        ]),
        ("RISK SCORE", [
            color("CRITICAL ≥80 ", C.RED + C.BOLD)  + "— Likely phishing / spoofed",
            color("HIGH     ≥60 ", C.RED)            + "— Multiple auth failures",
            color("MEDIUM   ≥40 ", C.ORANGE)         + "— Suspicious indicators",
            color("LOW      < 40", C.GREEN)           + "— Appears legitimate",
        ]),
        ("AUTH RESULTS", [
            color("pass    ", C.GREEN)   + "SPF/DKIM/DMARC aligned",
            color("fail    ", C.RED)     + "Hard fail — likely forged",
            color("softfail", C.ORANGE)  + " SPF ~all — suspicious",
            color("none    ", C.DIM)     + "No record published",
        ]),
        ("OUTPUT FILES", [
            "oheader_<ts>.json     — full analysis report",
            "oheader_batch_<ts>.csv — batch summary",
        ]),
    ]

    for title, lines in sections:
        hline = "  ┌─ " + title
        pad   = 60 - len(hline)
        print(color("║", C.CYAN) + color(hline, C.YELLOW) +
              " " * max(pad, 0) + color("║", C.CYAN))
        for line in lines:
            raw  = strip_ansi(line)
            rp   = "  │  " + raw
            pad2 = 60 - len(rp)
            print(color("║", C.CYAN) + "  │  " + line +
                  " " * max(pad2, 0) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * 60 + color("║", C.CYAN))

    print(color("╚" + "═" * 60 + "╝", C.CYAN))
    print()
