"""
email_parser.py
----------------
Parses the simple, human-readable .txt email format used by this project's
examples/ folder into an src.rules.Email object.

File format (see examples/*.txt for real samples):

    From: HDFC Bank Alerts <alerts@hdfc-secure-verify.com>
    Subject: URGENT: Your account will be suspended
    Links:
    http://192.168.1.5/login
    http://bit.ly/abc123
    LinkTextPairs:
    www.hdfcbank.com|||http://hdfc-secure-verify.com/login
    Body:
    Dear Customer, we have detected unusual activity on your account...
    (rest of the email body, can span multiple lines)

Only "From:", "Subject:", and "Body:" are required. "Links:" and
"LinkTextPairs:" are optional sections.
"""

from __future__ import annotations

from pathlib import Path

from rules import Email


def parse_email_file(path: Path) -> Email:
    raw = Path(path).read_text(encoding="utf-8")
    return parse_email_text(raw)


def parse_email_text(raw: str) -> Email:
    sender, subject = "", ""
    links: list[str] = []
    display_link_pairs: list[tuple[str, str]] = []
    body_lines: list[str] = []

    section = None  # None | "links" | "pairs" | "body"
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("From:"):
            sender = stripped[len("From:"):].strip()
            section = None
        elif stripped.startswith("Subject:"):
            subject = stripped[len("Subject:"):].strip()
            section = None
        elif stripped == "Links:":
            section = "links"
        elif stripped == "LinkTextPairs:":
            section = "pairs"
        elif stripped == "Body:":
            section = "body"
        elif section == "links" and stripped:
            links.append(stripped)
        elif section == "pairs" and stripped and "|||" in stripped:
            display_text, href = stripped.split("|||", 1)
            display_link_pairs.append((display_text.strip(), href.strip()))
        elif section == "body":
            body_lines.append(line)

    return Email(
        sender=sender,
        subject=subject,
        body="\n".join(body_lines).strip(),
        links=links,
        display_link_pairs=display_link_pairs,
    )


def parse_plain_text(text: str) -> Email:
    """
    Fallback for when the user just pastes raw email text with no
    structured From/Subject/Body markers -- treats everything as the body.
    """
    return Email(sender="", subject="", body=text.strip(), links=[], display_link_pairs=[])
