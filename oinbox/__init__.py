# OInbox — Phishing Email Header Analyzer
# Parses raw email headers and assesses them for phishing: SPF / DKIM
# / DMARC / ARC authentication results, the Received hop path, sender
# spoofing, lookalike / homoglyph domains, risky attachments, optional
# offline-friendly GeoIP lookup, and a weighted risk score — with
# single-message and batch (folder) modes and JSON / CSV reports.
# Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
