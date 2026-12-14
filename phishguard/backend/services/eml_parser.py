import email
from email import policy
from email.parser import BytesParser


def parse_eml_bytes(raw_bytes: bytes) -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    sender = str(msg.get("From", "")).strip()
    reply_to = str(msg.get("Reply-To", "")).strip()
    return_path = str(msg.get("Return-Path", "")).strip()
    subject = str(msg.get("Subject", "(No Subject)")).strip()
    date_hdr = str(msg.get("Date", "")).strip()

    body_text = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = part.get_content_disposition()
            filename = part.get_filename()
            content_type = part.get_content_type()
            if disposition == "attachment" or filename:
                attachments.append(
                    {
                        "filename": filename or "unnamed_attachment",
                        "content_type": content_type,
                    }
                )
            elif content_type == "text/plain" and not body_text:
                try:
                    body_text = part.get_content()
                except Exception:
                    body_text = part.get_payload(decode=True).decode("utf-8", errors="replace")
            elif content_type == "text/html" and not body_text:
                try:
                    body_text = part.get_content()
                except Exception:
                    body_text = part.get_payload(decode=True).decode("utf-8", errors="replace")
    else:
        try:
            body_text = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True)
            body_text = payload.decode("utf-8", errors="replace") if payload else str(msg.get_payload())

    return {
        "sender": sender or "unknown@sender.local",
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject or "(No Subject)",
        "date": date_hdr,
        "body": (body_text or "").strip(),
        "attachments": attachments,
    }
