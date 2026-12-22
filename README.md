<h1 align="center">🦉 OInbox</h1>

<p align="center"><b>Phishing Email Header Analyzer</b><br/>
SPF · DKIM · DMARC · ARC · hop path · spoofing · lookalike domains · risk scoring</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OInbox/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only email you are permitted to inspect. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OInbox parses raw email headers and assesses them for phishing. It reads SPF /
DKIM / DMARC / ARC authentication results, reconstructs the `Received` hop path,
detects sender spoofing (From vs Return-Path vs authenticated domain), flags
lookalike / homoglyph domains against a brand list, spots free-mail and
bulk-mailer senders and risky attachments, optionally enriches sender IPs with a
GeoIP lookup, and rolls everything into a weighted risk score. It works on a
single pasted message or file, or batch-analyses a folder, and writes JSON and
CSV reports.

## 💭 Why I built this

When a suspicious email lands, the answer is in the headers — but reading them by
hand is slow and easy to get wrong. I wanted one tool that takes the raw headers
and immediately says: did authentication pass, does the From match the path, is
this a lookalike of a real brand, what's the attachment, and how risky is it
overall — scored and exportable, with a batch mode for a whole quarantine folder.

## ✨ Features

- **Authentication** — SPF / DKIM / DMARC / ARC results parsing
- **Hop path** — `Received` chain, first external IP, private-IP awareness
- **Spoofing** — From vs Return-Path vs authenticated domain mismatch
- **Lookalike domains** — homoglyph normalisation against a brand list
- **Free-mail / bulk-mailer** sender detection
- **Attachments** — extracts names, flags risky extensions
- **GeoIP** — optional sender-IP enrichment (`--geoip` / `--no-geoip`)
- **Risk score** with a graded verdict (exit 2 on high risk)
- **Batch mode** over a folder, **JSON / CSV** reports
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OInbox.git
cd OInbox
pip install .          # installs the `OInbox` command
# or: python3 -m oinbox
```

## 🚀 Usage

```bash
OInbox                                   # interactive menu
OInbox --file message.eml                # analyse a single message
OInbox --file message.eml --json         # machine-readable output
OInbox --batch ./quarantine --quiet      # analyse a folder
OInbox --file message.eml --no-geoip     # skip the network lookup
OInbox --version
```

## 🗂️ Project layout

A Python package (`oinbox/`): `identity_constants`, `logging_setup`,
`colour_design_system`, `banner`, `help_text`, `ui_primitives`, `config_model`,
`session_state`, `geoip`, `regex_parsers`, `lookalike`, `analyzer`, `render`,
`reports`, `interactive_modules`, `cli_mode`, `main_menu`, `arg_parser` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OInbox/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
