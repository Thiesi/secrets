"""
Mail texts. Recipients of a link get German and English in one mail (we
don't know their language); account holders get mail in their own language.
No mail ever contains a secret.

Long texts live here per language (MAILS) rather than in the UI catalogue.
"""
from zoneinfo import ZoneInfo

from . import mailer
from .config import settings
from .util import parse_iso, show_address

MAILS = {
    "en": {
        "footer": "This message was sent automatically by {url}, part of NETWORK XXIII. Questions: {contact}",
        "no_label": "without label",
        "copy_subject": "Copy: one-time link sent",
        "copy_body": "You sent a one-time link{label} to:\n\n{list}\n\nThe links themselves are not included in this copy, "
                     "because only the recipients should be able to open them.\n\nStatus: {url}/links\n",
        "opened_subject": "Your link was opened: {label}",
        "opened_body": "Your one-time link “{label}”{who} was opened ({browser}). View {n} of {m}.\n\n"
                       "If that wasn't the intended person, revoke the link and change the secret.\n\nDetails: {url}/links/{share}\n",
        "destroyed_subject": "Secret deleted after wrong passphrases",
        "destroyed_body": "Someone entered a wrong passphrase for your one-time link “{label}” too often, so the secret was deleted.\n\n"
                          "If the recipient just mistyped, share the secret again. If not, someone else may have the link: "
                          "consider changing the secret.\n\nDetails: {url}/links/{share}\n",
        "expired_subject": "Link expired unopened: {label}",
        "expired_body": "Your one-time link “{label}” expired before it was opened{by}\n\n"
                        "The secret has been deleted. If it's still needed, share it again.\n\nDetails: {url}/links/{share}\n",
        "expired_by": " by:\n\n{list}",
    },
    "de": {
        "footer": "Diese Nachricht wurde automatisch von {url} verschickt, einem Dienst von NETWORK XXIII. Fragen: {contact}",
        "no_label": "ohne Bezeichnung",
        "copy_subject": "Kopie: Einmal-Link verschickt",
        "copy_body": "Du hast einen Einmal-Link{label} verschickt an:\n\n{list}\n\nDie Links selbst stehen nicht in dieser Kopie, "
                     "weil nur die Empfänger:innen sie öffnen können sollen.\n\nStatus: {url}/links\n",
        "opened_subject": "Dein Link wurde geöffnet: {label}",
        "opened_body": "Dein Einmal-Link „{label}“{who} wurde geöffnet ({browser}). Abruf {n} von {m}.\n\n"
                       "Falls das nicht die richtige Person war: Widerrufe den Link und ändere das Geheimnis.\n\nDetails: {url}/links/{share}\n",
        "destroyed_subject": "Geheimnis nach falschen Passphrasen gelöscht",
        "destroyed_body": "Für deinen Einmal-Link „{label}“ wurde zu oft eine falsche Passphrase eingegeben, deshalb wurde das Geheimnis gelöscht.\n\n"
                          "Wenn sich die Empfänger:in nur vertippt hat, teile das Geheimnis neu. Wenn nicht, hat vielleicht jemand anderes "
                          "den Link: Ändere dann besser das Geheimnis.\n\nDetails: {url}/links/{share}\n",
        "expired_subject": "Link ungeöffnet abgelaufen: {label}",
        "expired_body": "Dein Einmal-Link „{label}“ ist abgelaufen, ohne dass er geöffnet wurde{by}\n\n"
                        "Das Geheimnis ist gelöscht. Wenn es noch gebraucht wird, teile es neu.\n\nDetails: {url}/links/{share}\n",
        "expired_by": ". Nicht geöffnet von:\n\n{list}",
    },
}


def _t(lang: str, key: str, **kw) -> str:
    text = MAILS.get(lang, MAILS["en"]).get(key) or MAILS["en"][key]
    return text.format(**kw) if kw else text


def _when(iso_value: str, lang: str) -> str:
    dt = parse_iso(iso_value).astimezone(ZoneInfo("Europe/Berlin"))
    return dt.strftime("%d.%m.%Y, %H:%M") if lang == "de" else dt.strftime("%d %b %Y, %H:%M")


def _duration(hours: int, lang: str) -> str:
    if hours % 24 == 0:
        days = hours // 24
        if lang == "de":
            return "1 Tag" if days == 1 else f"{days} Tage"
        return "1 day" if days == 1 else f"{days} days"
    if lang == "de":
        return "1 Stunde" if hours == 1 else f"{hours} Stunden"
    return "1 hour" if hours == 1 else f"{hours} hours"


def _send(to: str, lang: str, key: str, **kw) -> None:
    footer = _t(lang, "footer", url=settings.public_url, contact=settings.contact_email)
    body = _t(lang, f"{key}_body", **kw)
    subject = _t(lang, f"{key}_subject", **{k: v for k, v in kw.items() if k == "label"})
    mailer.send(to, subject, f"{body}\n-- \n{footer}\n")


# ── Links ─────────────────────────────────────────────────────

def link_to_recipient(user, recipient: str, url: str, hours: int, views: int, has_pass: bool) -> None:
    name, email = user["name"], show_address(user["email"])
    de = (
        f"Hallo,\n\n{name} ({email}) hat über {settings.public_url} ein Geheimnis mit dir geteilt, "
        f"zum Beispiel ein Passwort.\n\nÖffne diesen Link und klicke auf „Geheimnis anzeigen“:\n\n{url}\n\n"
        f"Der Link ist {_duration(hours, 'de')} gültig und kann {views}× geöffnet werden. "
        "Danach wird das Geheimnis gelöscht."
        + ("\nDu brauchst zusätzlich eine Passphrase. Die bekommst du von der absendenden Person auf anderem Weg." if has_pass else "")
        + "\n\nDiese Seite fragt nie nach deinem NETWORK-XXIII-Passwort. "
        f"Wenn du diese Nachricht nicht erwartet hast, wende dich an {settings.contact_email}.\n"
    )
    en = (
        f"Hello,\n\n{name} ({email}) has shared a secret with you via {settings.public_url}, "
        f"for example a password.\n\nOpen this link and click “Reveal secret”:\n\n{url}\n\n"
        f"The link is valid for {_duration(hours, 'en')} and can be opened {views} time(s). "
        "After that the secret is deleted."
        + ("\nYou also need a passphrase, which the sender will give you separately." if has_pass else "")
        + "\n\nThis page never asks for your NETWORK XXIII password. "
        f"If you didn't expect this message, contact {settings.contact_email}.\n"
    )
    footer = f"{_t('de', 'footer', url=settings.public_url, contact=settings.contact_email)}\n" \
             f"{_t('en', 'footer', url=settings.public_url, contact=settings.contact_email)}"
    # The pointer to the English text comes first, so English speakers see it before the German part.
    body = f"(English version below)\n\n{de}\n— English —\n\n{en}\n-- \n{footer}\n"
    subject = f"{name} hat ein Geheimnis mit dir geteilt / shared a secret with you"
    mailer.send(recipient, subject, body, sender_name=name, reply_to=email, link_mail=True)


def copy_to_sender(user, recipients: list[str], label: str | None) -> None:
    lang = user["lang"] or "en"
    _send(user["email"], lang, "copy", label=f" ({label})" if label else "",
          list="\n".join(f"  {show_address(r)}" for r in recipients), url=settings.public_url)


def opened(row, views: int, browser: str) -> None:
    lang = row["sender_lang"] or "en"
    _send(row["sender_email"], lang, "opened", label=row["label"] or _t(lang, "no_label"),
          who=f" ({show_address(row['recipient'])})" if row["recipient"] else "", browser=browser,
          n=views, m=row["max_views"], url=settings.public_url, share=row["share_id"])


def destroyed(row) -> None:
    lang = row["sender_lang"] or "en"
    _send(row["sender_email"], lang, "destroyed", label=row["label"] or _t(lang, "no_label"),
          url=settings.public_url, share=row["share_id"])


def expired_unopened(user, share, unopened: list[str]) -> None:
    lang = user["lang"] or "en"
    names = [r for r in unopened if r]
    by = _t(lang, "expired_by", list="\n".join(f"  {show_address(r)}" for r in names)) if names else "."
    _send(user["email"], lang, "expired", label=share["label"] or _t(lang, "no_label"), by=by,
          url=settings.public_url, share=share["id"])
