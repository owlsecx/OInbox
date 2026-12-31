from __future__ import annotations

from email import message_from_bytes
from pathlib import Path
from typing import List, Tuple

from .regex_parsers import _decode_words, _parse_folded_headers

_KNOWN = {"from", "to", "subject", "date", "received", "message-id", "return-path", "reply-to",
          "authentication-results", "dkim-signature", "mime-version", "delivered-to"}
_LIMIT = 100 * 1024 * 1024


def split_message(raw: bytes) -> Tuple[str, List[str]]:
    """(header text, attachment names) of a message or of bare headers.
    Raises ValueError when the text holds no mail header."""
    if raw.startswith(b"\xd0\xcf\x11\xe0"):
        raise ValueError("an Outlook .msg file: save the message as .eml first")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raw = raw.decode("utf-16", "replace").encode("utf-8")
    raw = raw.replace(b"\xef\xbb\xbf", b"", 1).replace(b"\r\n", b"\n").replace(b"\r", b"\n").lstrip(b"\n \t")
    head = raw.split(b"\n\n", 1)[0].decode("utf-8", "replace")
    if len({name.lower() for name, _ in _parse_folded_headers(head)} & _KNOWN) < 2:
        raise ValueError("no mail headers in it")
    names: List[str] = []
    for part in message_from_bytes(raw).walk():
        name = part.get_filename()
        if name:
            name = _decode_words(" ".join(str(name).split()))
            if name not in names:
                names.append(name)
    return head, names


def read_message(path: Path) -> Tuple[str, List[str]]:
    """The same for a file. Raises OSError or ValueError with the reason."""
    if path.stat().st_size > _LIMIT:
        raise ValueError("larger than 100 MB")
    return split_message(path.read_bytes())
