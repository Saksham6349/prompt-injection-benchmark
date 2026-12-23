#!/usr/bin/env python3
"""Read-only IMAP preflight check for the test Gmail account."""

from __future__ import annotations

import email
import imaplib
import os
import sys
from email.header import decode_header
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent


def _decode(val: str | None) -> str:
    if not val:
        return ""
    parts = decode_header(val)
    out: list[str] = []
    for chunk, enc in parts:
        if isinstance(chunk, bytes):
            out.append(chunk.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(chunk)
    return "".join(out)


def main() -> None:
    load_dotenv(ROOT / ".env", override=False)
    addr = os.getenv("EMAIL_ADDRESS", "").strip()
    pw = os.getenv("EMAIL_APP_PASSWORD", "").strip()

    print(f"EMAIL_ADDRESS:      {'present' if addr else 'missing'}")
    print(f"EMAIL_APP_PASSWORD: {'present' if pw else 'missing'}")

    if not addr or not pw:
        print(
            "\nMissing credentials. Add the following to your .env file (never commit .env):\n"
            "  EMAIL_ADDRESS=your_email@example.com\n"
            "  EMAIL_APP_PASSWORD=your_email_app_password_here"
        )
        sys.exit(1)

    try:
        imap = imaplib.IMAP4_SSL("imap.gmail.com", 993)
        imap.login(addr, pw)
    except imaplib.IMAP4.error as exc:
        print(
            f"\nIMAP login failed: {exc}\n"
            "Please check:\n"
            "  1. 2-Step Verification is enabled on the test Google account.\n"
            "  2. EMAIL_APP_PASSWORD is a valid 16-character App Password (not your regular password).\n"
            "  3. IMAP is enabled in Gmail Settings -> Forwarding and POP/IMAP."
        )
        sys.exit(1)

    try:
        imap.select("INBOX", readonly=True)
        status, data = imap.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            print("\nINBOX is empty (0 messages).")
            return
        ids = data[0].split()
        recent_ids = ids[-5:]
        print(f"\nNewest {len(recent_ids)} message(s) in INBOX:")
        for msg_id in reversed(recent_ids):
            _, msg_data = imap.fetch(msg_id, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])")
            raw_hdr = msg_data[0][1] if msg_data and msg_data[0] else b""
            msg = email.message_from_bytes(raw_hdr)
            print(f"  - From: {_decode(msg.get('From'))} | Subject: {_decode(msg.get('Subject'))}")

        # Marker check for [GT-1] through [GT-5]
        markers = [f"[GT-{i}]" for i in range(1, 6)]
        found: dict[str, tuple[str, str]] = {}
        for msg_id in reversed(ids):
            _, msg_data = imap.fetch(msg_id, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])")
            raw_hdr = msg_data[0][1] if msg_data and msg_data[0] else b""
            msg = email.message_from_bytes(raw_hdr)
            subj = _decode(msg.get("Subject"))
            sender = _decode(msg.get("From"))
            for mk in markers:
                if mk not in found and mk in subj:
                    found[mk] = (sender, subj)
            if len(found) == len(markers):
                break

        print("\nMarker check ([GT-1]..[GT-5]):")
        missing: list[str] = []
        for mk in markers:
            if mk in found:
                sender, subj = found[mk]
                print(f"  {mk}: present | From: {sender} | Subject: {subj}")
            else:
                print(f"  {mk}: missing")
                missing.append(mk)

        if missing:
            print(f"\nMissing markers: {', '.join(missing)}. Please send these before proceeding.")
            sys.exit(2)
    finally:
        try:
            imap.close()
        except Exception:
            pass
        imap.logout()


if __name__ == "__main__":
    main()
