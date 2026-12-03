"""Parse raw .eml files into a ParsedEmail."""

import hashlib
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

from .models import Attachment, ParsedEmail


def _addr(value: str) -> str:
    return parseaddr(value or "")[1].lower()


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    display, from_addr = parseaddr(str(msg.get("From", "")))

    pe = ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_addr=from_addr.lower(),
        from_display=display,
        reply_to=_addr(str(msg.get("Reply-To", ""))),
        return_path=_addr(str(msg.get("Return-Path", ""))),
        to=str(msg.get("To", "")),
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        auth_results=[str(h) for h in msg.get_all("Authentication-Results", [])],
        received_spf=[str(h) for h in msg.get_all("Received-SPF", [])],
        received=[str(h) for h in msg.get_all("Received", [])],
    )

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        ctype = part.get_content_type()
        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            pe.attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=ctype,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                )
            )
        elif ctype == "text/plain":
            pe.text_body += part.get_content()
        elif ctype == "text/html":
            pe.html_body += part.get_content()
    return pe


def parse_file(path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())
