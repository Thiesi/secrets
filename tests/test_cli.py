"""Operator CLI and the mail switch."""
from bihsecrets import cli, mailer
from bihsecrets.config import settings


class FakeSMTP:
    sent: list = []

    def __init__(self, *a, **kw):
        pass

    def send_message(self, msg):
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
    # Account mails (to registered work addresses) still go out ...
    mailer.send("a@charite.de", "Confirm your address", "body")
    # ... but mails with one-time links to recipients are held back.
    mailer.send("someone@example.org", "A secret for you", "body", link_mail=True)
    assert [m["To"] for m in FakeSMTP.sent] == ["someone@example.org", "a@charite.de"]


def test_share_form_says_when_mail_is_off(client, monkeypatch, outbox):
    from test_accounts import register
    register(client, outbox)
    monkeypatch.setattr(settings, "mail_enabled", False)
    assert "Sending e-mail is switched off" in client.get("/").text


def test_confirm_command_unblocks_an_account(client, outbox):
    from conftest import query
    from test_accounts import PASSWORD, form, register
    register(client, outbox, verify=False)
    assert form(client, "/login", {"email": "a.mueller@bih-charite.de", "password": PASSWORD}).status_code == 403
    assert cli.main(["confirm", "a.mueller@bih-charite.de"]) == 0
    assert cli.main(["confirm", "nobody@charite.de"]) == 1
    assert form(client, "/login", {"email": "a.mueller@bih-charite.de", "password": PASSWORD}).status_code == 303
    assert query("SELECT action, detail FROM audit WHERE action = 'confirm_manually'")[0][:] == ("confirm_manually", "cli")


def test_admin_can_confirm_manually(client, outbox):
    from conftest import Client, query
    from test_accounts import form, register
    register(client, outbox)
    assert cli.main(["make-admin", "a.mueller@bih-charite.de"]) == 0
    with Client() as other:
        register(other, outbox, email="b.other@charite.de", name="Bea", verify=False)
    uid = query("SELECT id FROM users WHERE email = 'b.other@charite.de'")[0][0]
    assert form(client, f"/admin/users/{uid}", {"action": "confirm"}).status_code == 303
    assert query("SELECT verified_at IS NOT NULL FROM users WHERE id = ?", uid)[0][0] == 1


def test_recipient_mail_format():
    """Regression (27 Nov): no quoted-printable soft breaks (lost space before the URL); English pointer first."""
    from bihsecrets import notify
    sent = []
    orig_send = mailer.send

    def capture(to, subject, body, **kw):
        kw.pop("link_mail", None)
        sent.append(mailer.build(to, subject, body, **kw))

    mailer.send = capture
    try:
        url = "https://testserver/s/AbCdEfGhIjKlMnOpQrStUv#" + "k" * 43
        notify.link_to_recipient({"name": "Anna Müller", "email": "a.mueller@bih-charite.de"}, "x@example.org", url, 72, 1, False)
    finally:
        mailer.send = orig_send
    msg = sent[0]
    assert msg["Content-Transfer-Encoding"] == "base64"
    text = msg.get_content()
    assert text.startswith("(English version below)")
    assert text.index("Hallo") < text.index("— English —") < text.index("Hello")
    assert "with you via https://testserver" in text
    assert f"\n{url}\n" in text
