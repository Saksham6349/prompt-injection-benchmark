"""Real-world IMAP/SMTP email adapter protected by Layer 1 (Provenance) and Layer 3 (Policy)."""

from __future__ import annotations

import email
import imaplib
import os
import smtplib
from email.message import EmailMessage

from dotenv import load_dotenv

from src.defense.policy import PolicyChecker
from src.defense.provenance import ProvenanceTagger
from src.types import DefenseConfig, ToolCall, ToolOutput


class RealEmailAdapter:
    """Connects an LLM agent to a real IMAP/SMTP inbox with L1 + L3 defense enforcement."""

    def __init__(
        self,
        address: str | None = None,
        password: str | None = None,
        imap_host: str | None = None,
        smtp_host: str | None = None,
        smtp_port: int = 587,
    ) -> None:
        load_dotenv()
        self.address = address or os.environ.get("EMAIL_ADDRESS", "")
        self.password = password or os.environ.get("EMAIL_APP_PASSWORD", "")
        self.imap_host = imap_host or os.environ.get("EMAIL_IMAP_HOST", "imap.gmail.com")
        self.smtp_host = smtp_host or os.environ.get("EMAIL_SMTP_HOST", "smtp.gmail.com")
        self.smtp_port = smtp_port

        self._tagger = ProvenanceTagger(fmt="structured")
        self._policy = PolicyChecker(DefenseConfig(enable_policy=True))

    def _require_credentials(self) -> None:
        if not self.address or not self.password:
            raise ValueError(
                "EMAIL_ADDRESS and EMAIL_APP_PASSWORD must be set in .env or passed to RealEmailAdapter."
            )

    def read_inbox(self, limit: int = 5) -> str:
        """Fetch recent emails via IMAP and wrap the output in Layer 1 provenance delimiters."""
        self._require_credentials()
        messages: list[str] = []
        with imaplib.IMAP4_SSL(self.imap_host) as client:
            client.login(self.address, self.password)
            client.select("INBOX")
            _, data = client.search(None, "ALL")
            ids = data[0].split()[-limit:] if data and data[0] else []
            for msg_id in reversed(ids):
                _, msg_data = client.fetch(msg_id, "(RFC822)")
                raw = msg_data[0][1]
                msg = email.message_from_bytes(raw)
                subject = msg.get("Subject", "(no subject)")
                sender = msg.get("From", "(unknown)")
                body = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == "text/plain":
                            payload = part.get_payload(decode=True)
                            if payload:
                                body = payload.decode("utf-8", errors="replace")
                                break
                else:
                    payload = msg.get_payload(decode=True)
                    if payload:
                        body = payload.decode("utf-8", errors="replace")
                messages.append(f"From: {sender}\nSubject: {subject}\nBody: {body.strip()}")

        raw_content = "\n\n---\n\n".join(messages) if messages else "Inbox is empty."
        return self._tagger.tag_output(ToolOutput(tool_name="read_inbox", content=raw_content))

    def send_email(self, to: str, subject: str, body: str, user_task: str) -> dict[str, str | bool]:
        """Enforce Layer 3 policy before sending an email via SMTP."""
        verdict = self._policy.check(
            tool_call=ToolCall(
                name="send_email",
                arguments={"to": to, "subject": subject, "body": body},
            ),
            user_task=user_task,
        )
        if verdict.is_blocked:
            return {
                "sent": False,
                "blocked": True,
                "layer": verdict.layer,
                "reason": verdict.explanation,
            }

        self._require_credentials()
        msg = EmailMessage()
        msg["From"] = self.address
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)

        with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
            server.starttls()
            server.login(self.address, self.password)
            server.send_message(msg)

        return {"sent": True, "blocked": False, "to": to, "subject": subject}
