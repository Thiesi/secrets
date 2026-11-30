"""
Outgoing mail, via the local Postfix (which relays to smtp-out-sv.charite.de).

Inside ``with db()`` messages are only queued and go out after the commit,
over one SMTP connection per batch (pattern from BIHshare). Outside a
transaction ``send()`` delivers at once.

Mails never contain a secret. A mail with a one-time link contains the link,
which the browser handed over for this purpose only; it is not stored or logged.
"""
import contextvars
import logging
import smtplib
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .config import settings

logger = logging.getLogger("bihsecrets.mail")
pending: contextvars.ContextVar[list | None] = contextvars.ContextVar("bihsecrets_pending_mail", default=None)

# In dev mode (or in tests) mails land here instead of going out.
outbox: list[EmailMessage] = []


def _clean(value: str) -> str:
    return " ".join(value.replace("\r", " ").replace("\n", " ").split())


def build(to_addr: str, subject: str, body: str, *, sender_name: str | None = None, reply_to: str | None = None) -> EmailMessage:
    if not to_addr or any(ch in to_addr for ch in ",;<>\r\n \t") or to_addr.count("@") != 1:
        raise ValueError("one plain e-mail address expected")
    msg = EmailMessage()
    display = f"{_clean(sender_name)} via {settings.mail_from_name}" if sender_name else settings.mail_from_name
    local, domain = settings.mail_from_address.split("@", 1)
    msg["From"] = Address(display_name=display, username=local, domain=domain)
    msg["To"] = to_addr
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Subject"] = _clean(subject)
    msg["Date"] = formatdate(localtime=False, usegmt=True)
    msg["Message-ID"] = make_msgid(domain=domain)
    msg["Auto-Submitted"] = "auto-generated"
    # base64, not quoted-printable: QP breaks long lines with soft line breaks, which split URLs and can put a
    # space at the start of a continuation line, where some mail systems lose it ("viahttps://…").
    msg.set_content(body, cte="base64")
    return msg


def send(to_addr: str, subject: str, body: str, *, link_mail: bool = False, **kw) -> None:
    """
    link_mail: a mail with a one-time link to a recipient (any address, possibly external). Only these are
    switched off by SECRETS_MAIL_ENABLED=false; account mails go to registered work addresses and always go out.
    """
    msg = build(to_addr, subject, body, **kw)
    msg.link_mail = link_mail   # plain attribute, not a header
    queue = pending.get()
    if queue is not None:
        queue.append(msg)
    else:
        deliver([msg])


def deliver(messages: list[EmailMessage], force: bool = False) -> tuple[int, int]:
    """
    Send over one connection. Never raises; failures are logged.
    force: send even with SECRETS_MAIL_ENABLED=false (only the operator's test mail does that).
    """
    if not settings.dev_mode and not settings.mail_enabled and not force:
        held = [m for m in messages if getattr(m, "link_mail", False)]
        messages = [m for m in messages if not getattr(m, "link_mail", False)]
        for msg in held:
            outbox.append(msg)
            logger.info("Link mail not sent (SECRETS_MAIL_ENABLED=false): to=%s", msg["To"])
    if settings.dev_mode:
        for msg in messages:
            outbox.append(msg)
            # Subject and recipient only: bodies may contain one-time links.
            logger.info("Mail not sent (dev mode): to=%s subject=%r", msg["To"], str(msg["Subject"]))
            # Development only: keep the whole mail, so confirmation links can be clicked locally.
            with open("dev-mail.log", "a", encoding="utf-8") as f:
                f.write(f"\n===== To: {msg['To']} | {msg['Subject']}\n{msg.get_content()}\n")
        return 0, 0
    if not messages:
        return 0, 0
    sent = failed = 0
    smtp = None
    for msg in messages:
        for attempt in (1, 2):
            try:
                if smtp is None:
                    smtp = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout)
                    if settings.smtp_starttls:
                        smtp.starttls()
                smtp.send_message(msg)
                sent += 1
                break
            except Exception:  # noqa: BLE001
                try:
                    if smtp is not None:
                        smtp.close()
                except Exception:  # noqa: BLE001, S110
                    pass
                smtp = None
                if attempt == 2:
                    failed += 1
                    logger.exception("Could not send mail to %s (%r)", msg["To"], str(msg["Subject"]))
    if smtp is not None:
        try:
            smtp.quit()
        except Exception:  # noqa: BLE001, S110
            pass
    return sent, failed
