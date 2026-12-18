"""Operator CLI (backup, forget, disable) and mail transports."""
import sqlite3

from nxsecrets import cli, mailer
from nxsecrets.config import settings
from conftest import query, sign_in
from test_links import make_link


class FakeSMTP:
    sent: list = []

    def __init__(self, *a, **kw):
        pass

    def send_message(self, msg, from_addr=None):
        assert from_addr == "secrets-noreply@networkxxiii.de"      # the envelope stays lowercase
        FakeSMTP.sent.append(msg)

    def quit(self):
        pass


def test_mail_switch(monkeypatch):
    FakeSMTP.sent = []
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(settings, "mail_enabled", False)
    # The operator's test mail goes out although mail is switched off.
    assert cli.main(["test-mail", "someone@example.org"]) == 0
    assert [m["To"] for m in FakeSMTP.sent] == ["someone@example.org"]
    # Notifications to account holders still go out ...
    mailer.send("anna@example.org", "Your link was opened", "body")
    # ... but mails with one-time links to recipients are held back.
    mailer.send("someone@example.org", "A secret for you", "body", link_mail=True)
    assert [m["To"] for m in FakeSMTP.sent] == ["someone@example.org", "anna@example.org"]


def test_sendmail_transport(monkeypatch):
    calls = []

    class Done:
        returncode = 0
        stderr = b""

    def fake_run(args, input, **kw):  # noqa: A002
        calls.append((args, input))
        return Done()

    monkeypatch.setattr(settings, "mail_transport", "sendmail")
    monkeypatch.setattr(mailer.subprocess, "run", fake_run)
    msg = mailer.build("x@example.org", "Subject", "body")
    assert mailer.deliver([msg]) == (1, 0)
    args, raw = calls[0]
    assert args == ["/usr/sbin/sendmail", "-t", "-i", "-f", "secrets-noreply@networkxxiii.de"]
    assert b"To: x@example.org" in raw
    assert b"From: NETWORK XXIII Secrets <secrets-noreply@NETWORKXXIII.de>" in raw   # what people read

    Done.returncode = 75
    assert mailer.deliver([msg]) == (0, 1)


def test_share_form_says_when_mail_is_off(anna, monkeypatch):
    monkeypatch.setattr(settings, "mail_enabled", False)
    assert "Sending e-mail is switched off" in anna.get("/").text


def test_backup_never_contains_ciphertext(anna, tmp_path):
    make_link(anna, payload={"v": 1, "s": "do-not-back-me-up"})
    out = tmp_path / "secrets-backup.sqlite"
    assert cli.main(["backup", str(out)]) == 0
    conn = sqlite3.connect(out)
    try:
        assert conn.execute("SELECT COUNT(*), COUNT(ciphertext), COUNT(iv) FROM links").fetchone() == (1, 0, 0)
        assert conn.execute("SELECT email FROM users").fetchone() == ("anna@example.org",)
    finally:
        conn.close()
    assert b"do-not-back-me-up" not in out.read_bytes()
    # The live database is untouched: the link still works.
    assert query("SELECT COUNT(ciphertext) FROM links")[0][0] == 1
    assert not (tmp_path / "secrets-backup.sqlite.tmp").exists()


def test_forget_deletes_everything_about_a_subject(anna, client, provider):
    make_link(anna)
    sub = query("SELECT sub FROM users")[0][0]
    assert cli.main(["forget", sub]) == 0
    assert cli.main(["forget", sub]) == 0          # idempotent: the deletion hook may run twice
    for table in ("users", "sessions", "shares", "links", "events"):
        assert not query(f"SELECT 1 FROM {table}"), table  # noqa: S608
    assert query("SELECT action, target FROM audit WHERE action = 'forgotten'")[0][:] == ("forgotten", sub)


def test_disable_and_enable_by_address_or_subject(client, provider):
    sign_in(client, provider, sub="s-42")
    assert cli.main(["disable", "s-42", "abuse report"]) == 0
    assert query("SELECT disabled_reason FROM users")[0][0] == "abuse report"
    assert cli.main(["enable", "anna@example.org"]) == 0
    assert query("SELECT disabled_at FROM users")[0][0] is None
    assert cli.main(["disable", "nobody@example.org"]) == 1


def test_recipient_mail_format():
    """Regression: no quoted-printable soft breaks (lost space before the URL); English pointer first."""
    from nxsecrets import notify
    sent = []
    orig_send = mailer.send

    def capture(to, subject, body, **kw):
        kw.pop("link_mail", None)
        sent.append(mailer.build(to, subject, body, **kw))

    mailer.send = capture
    try:
        url = "https://testserver/s/AbCdEfGhIjKlMnOpQrStUv#" + "k" * 43
        notify.link_to_recipient({"name": "Anna Müller", "email": "anna@example.org"}, "x@example.org", url, 72, 1, False)
    finally:
        mailer.send = orig_send
    msg = sent[0]
    assert msg["Content-Transfer-Encoding"] == "base64"
    text = msg.get_content()
    assert text.startswith("(English version below)")
    assert text.index("Hallo") < text.index("— English —") < text.index("Hello")
    assert "with you via https://testserver" in text
    assert f"\n{url}\n" in text
    assert "NETWORK XXIII" in text and "webmaster@NETWORKXXIII.de" in text
