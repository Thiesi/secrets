"""
Mail texts. Recipients of a link get German and English in one mail (we
don't know their language); account holders get mail in their own language.
No mail ever contains a secret.

Long texts live here per language (MAILS) rather than in the UI catalogue.
"""
from zoneinfo import ZoneInfo

from . import mailer
from .config import settings
from .util import parse_iso

MAILS = {
    "en": {
        "footer": "This message was sent automatically by {url}, a service of IDEA. Questions: {contact}",
        "no_label": "without label",
        "internal": "from the Charité/BIH network",
        "external": "from outside the Charité/BIH network",
        "copy_subject": "Copy: one-time link sent",
        "copy_body": "You sent a one-time link{label} to:\n\n{list}\n\nThe links themselves are not included in this copy, "
                     "because only the recipients should be able to open them.\n\nStatus: {url}/links\n",
        "opened_subject": "Your link was opened: {label}",
        "opened_body": "Your one-time link “{label}”{who} was opened {where} ({browser}). View {n} of {m}.\n\n"
                       "If that wasn't the intended person, revoke the link and change the secret.\n\nDetails: {url}/links/{share}\n",
        "destroyed_subject": "Secret deleted after wrong passphrases",
        "destroyed_body": "Someone entered a wrong passphrase for your one-time link “{label}” too often, so the secret was deleted.\n\n"
                          "If the recipient just mistyped, share the secret again. If not, someone else may have the link: "
                          "consider changing the secret.\n\nDetails: {url}/links/{share}\n",
        "expired_subject": "Link expired unopened: {label}",
        "expired_body": "Your one-time link “{label}” expired before it was opened{by}\n\n"
                        "The secret has been deleted. If it's still needed, share it again.\n\nDetails: {url}/links/{share}\n",
        "expired_by": " by:\n\n{list}",
        "verify_subject": "Confirm your address for BIH Secrets",
        "verify_body": "Hello {name},\n\nplease confirm your address to activate your account at {base}:\n\n{base}/verify/{token}\n\n"
                       "The link is valid for 24 hours. If you didn't register, ignore this mail; the account stays inactive "
                       "and is deleted after 7 days.\n",
        "reset_subject": "New password for BIH Secrets",
        "reset_body": "Hello {name},\n\nyou can set a new password here:\n\n{base}/reset/{token}\n\n"
                      "The link is valid for 1 hour. If you didn't ask for this, ignore this mail; your password stays the same.\n",
        "reconfirm_subject": "Please confirm your BIH Secrets account",
        "reconfirm_body": "Hello {name},\n\nonce a year we ask account holders to confirm that their address is still in use:\n\n"
                          "{base}/reconfirm/{token}\n\nIf you don't confirm by {deadline}, the account will be disabled. "
                          "Links you created stay valid until they expire.\n",
    },
    "de": {
        "footer": "Diese Nachricht wurde automatisch von {url} verschickt, einem Dienst von IDEA. Fragen: {contact}",
        "no_label": "ohne Bezeichnung",
        "internal": "aus dem Charité-/BIH-Netz",
        "external": "von außerhalb des Charité-/BIH-Netzes",
        "copy_subject": "Kopie: Einmal-Link verschickt",
        "copy_body": "Du hast einen Einmal-Link{label} verschickt an:\n\n{list}\n\nDie Links selbst stehen nicht in dieser Kopie, "
                     "weil nur die Empfänger:innen sie öffnen können sollen.\n\nStatus: {url}/links\n",
        "opened_subject": "Dein Link wurde geöffnet: {label}",
        "opened_body": "Dein Einmal-Link „{label}“{who} wurde {where} geöffnet ({browser}). Abruf {n} von {m}.\n\n"
                       "Falls das nicht die richtige Person war: Widerrufe den Link und ändere das Geheimnis.\n\nDetails: {url}/links/{share}\n",
        "destroyed_subject": "Geheimnis nach falschen Passphrasen gelöscht",
        "destroyed_body": "Für deinen Einmal-Link „{label}“ wurde zu oft eine falsche Passphrase eingegeben, deshalb wurde das Geheimnis gelöscht.\n\n"
                          "Wenn sich die Empfänger:in nur vertippt hat, teile das Geheimnis neu. Wenn nicht, hat vielleicht jemand anderes "
                          "den Link: Ändere dann besser das Geheimnis.\n\nDetails: {url}/links/{share}\n",
        "expired_subject": "Link ungeöffnet abgelaufen: {label}",
        "expired_body": "Dein Einmal-Link „{label}“ ist abgelaufen, ohne dass er geöffnet wurde{by}\n\n"
                        "Das Geheimnis ist gelöscht. Wenn es noch gebraucht wird, teile es neu.\n\nDetails: {url}/links/{share}\n",
        "expired_by": ". Nicht geöffnet von:\n\n{list}",
        "verify_subject": "Bestätige deine Adresse für BIH Secrets",
        "verify_body": "Hallo {name},\n\nbitte bestätige deine Adresse, um dein Konto bei {base} zu aktivieren:\n\n{base}/verify/{token}\n\n"
                       "Der Link ist 24 Stunden gültig. Wenn du dich nicht registriert hast, ignoriere diese Mail; das Konto bleibt "
                       "inaktiv und wird nach 7 Tagen gelöscht.\n",
        "reset_subject": "Neues Passwort für BIH Secrets",
        "reset_body": "Hallo {name},\n\nhier kannst du ein neues Passwort festlegen:\n\n{base}/reset/{token}\n\n"
                      "Der Link ist 1 Stunde gültig. Wenn du das nicht angefordert hast, ignoriere diese Mail; dein Passwort bleibt gleich.\n",
        "reconfirm_subject": "Bitte bestätige dein Konto bei BIH Secrets",
        "reconfirm_body": "Hallo {name},\n\neinmal im Jahr bitten wir alle mit einem Konto zu bestätigen, dass ihre Adresse noch genutzt wird:\n\n"
                          "{base}/reconfirm/{token}\n\nWenn du nicht bis {deadline} bestätigst, wird das Konto deaktiviert. "
                          "Links, die du erstellt hast, bleiben bis zu ihrem Ablauf gültig.\n",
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
    footer = _t(lang, "footer", url=settings.base_url, contact=settings.contact_email)
    body = _t(lang, f"{key}_body", **kw)
    subject = _t(lang, f"{key}_subject", **{k: v for k, v in kw.items() if k == "label"})
    mailer.send(to, subject, f"{body}\n-- \n{footer}\n")


# ── Links ─────────────────────────────────────────────────────

def link_to_recipient(user, recipient: str, url: str, hours: int, views: int, has_pass: bool) -> None:
    name, email = user["name"], user["email"]
    de = (
        f"Hallo,\n\n{name} ({email}) hat über {settings.base_url} ein Geheimnis mit dir geteilt, "
        f"zum Beispiel ein Passwort.\n\nÖffne diesen Link und klicke auf „Geheimnis anzeigen“:\n\n{url}\n\n"
        f"Der Link ist {_duration(hours, 'de')} gültig und kann {views}× geöffnet werden. "
        "Danach wird das Geheimnis gelöscht."
        + ("\nDu brauchst zusätzlich eine Passphrase. Die bekommst du von der absendenden Person auf anderem Weg." if has_pass else "")
        + "\n\nDiese Seite fragt nie nach deinem Charité- oder BIH-Passwort. "
        f"Wenn du diese Nachricht nicht erwartet hast, wende dich an {settings.contact_email}.\n"
    )
    en = (
        f"Hello,\n\n{name} ({email}) has shared a secret with you via {settings.base_url}, "
        f"for example a password.\n\nOpen this link and click “Reveal secret”:\n\n{url}\n\n"
        f"The link is valid for {_duration(hours, 'en')} and can be opened {views} time(s). "
        "After that the secret is deleted."
        + ("\nYou also need a passphrase, which the sender will give you separately." if has_pass else "")
        + "\n\nThis page never asks for your Charité or BIH password. "
        f"If you didn't expect this message, contact {settings.contact_email}.\n"
    )
    footer = f"{_t('de', 'footer', url=settings.base_url, contact=settings.contact_email)}\n" \
             f"{_t('en', 'footer', url=settings.base_url, contact=settings.contact_email)}"
    # The pointer to the English text comes first, so English speakers see it before the German part.
    body = f"(English version below)\n\n{de}\n— English —\n\n{en}\n-- \n{footer}\n"
    subject = f"{name} hat ein Geheimnis mit dir geteilt / shared a secret with you"
    mailer.send(recipient, subject, body, sender_name=name, reply_to=email, link_mail=True)


def copy_to_sender(user, recipients: list[str], label: str | None) -> None:
    lang = user["lang"] or "en"
    _send(user["email"], lang, "copy", label=f" ({label})" if label else "",
          list="\n".join(f"  {r}" for r in recipients), url=settings.base_url)


def opened(row, views: int, zone: str | None, browser: str) -> None:
    lang = row["sender_lang"] or "en"
    where = _t(lang, zone) if zone in ("internal", "external") else ""
    _send(row["sender_email"], lang, "opened", label=row["label"] or _t(lang, "no_label"),
          who=f" ({row['recipient']})" if row["recipient"] else "", where=where, browser=browser,
          n=views, m=row["max_views"], url=settings.base_url, share=row["share_id"])


def destroyed(row) -> None:
    lang = row["sender_lang"] or "en"
    _send(row["sender_email"], lang, "destroyed", label=row["label"] or _t(lang, "no_label"),
          url=settings.base_url, share=row["share_id"])


def expired_unopened(user, share, unopened: list[str]) -> None:
    lang = user["lang"] or "en"
    names = [r for r in unopened if r]
    by = _t(lang, "expired_by", list="\n".join(f"  {r}" for r in names)) if names else "."
    _send(user["email"], lang, "expired", label=share["label"] or _t(lang, "no_label"), by=by,
          url=settings.base_url, share=share["id"])


# ── Accounts ──────────────────────────────────────────────────

def verify_address(email: str, name: str, token: str, lang: str) -> None:
    _send(email, lang, "verify", name=name, base=settings.base_url, token=token)


def reset_password(email: str, name: str, token: str, lang: str) -> None:
    _send(email, lang, "reset", name=name, base=settings.base_url, token=token)


def reconfirm(email: str, name: str, token: str, lang: str, deadline_iso: str) -> None:
    _send(email, lang, "reconfirm", name=name, base=settings.base_url, token=token, deadline=_when(deadline_iso, lang))
