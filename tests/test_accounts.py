"""Accounts: registration rules, confirmation, sign-in, TOTP, reset, and mailing links as a signed-in user."""
import re
import time

from bihsecrets import auth
from client_crypto import auth as link_auth
from client_crypto import create_link, decrypt, probe
from conftest import Client, query

PASSWORD = "lange-sichere-passphrase-42"


def form(client, path, data):
    return client.post(path, data={**data, "csrf": client.csrf()}, follow_redirects=False)


def link_from(mail, pattern):
    return re.search(pattern, mail.get_content()).group(1)


def register(client, outbox, email="a.mueller@bih-charite.de", name="Anna Müller", verify=True):
    r = form(client, "/register", {"email": email, "name": name, "password": PASSWORD})
    assert r.status_code == 303, r.text
    if verify:
        token = link_from(outbox[-1], r"/verify/([A-Za-z0-9_-]+)")
        r = client.get(f"/verify/{token}", follow_redirects=False)
        assert r.status_code == 303
    return r


def test_only_allowed_domains(client, outbox):
    for bad in ("x@gmail.com", "x@charite.de.evil.com", "x@sub.charite.de", "charite.de", "@charite.de"):
        r = form(client, "/register", {"email": bad, "name": "X", "password": PASSWORD})
        assert r.status_code == 400, bad
    assert not outbox
    for good in ("a@charite.de", "B@CFM-Charite.de", "c@dhzc-charite.de", "d@bih-charite.de"):
        assert form(client, "/register", {"email": good, "name": "X", "password": PASSWORD}).status_code == 303
    assert len(outbox) == 4


def test_account_works_only_after_confirmation(client, outbox):
    register(client, outbox, verify=False)
    r = form(client, "/login", {"email": "a.mueller@bih-charite.de", "password": PASSWORD})
    assert r.status_code == 403 and "confirm your address" in r.text
    token = link_from(outbox[-1], r"/verify/([A-Za-z0-9_-]+)")
    assert client.get(f"/verify/{token}", follow_redirects=False).status_code == 303
    assert client.get("/account").status_code == 200          # signed in by the confirmation link
    assert client.get(f"/verify/{token}").status_code == 400   # single use


def test_registration_does_not_reveal_existing_accounts(client, outbox):
    register(client, outbox)
    with Client() as other:
        r = form(other, "/register", {"email": "a.mueller@bih-charite.de", "name": "Mallory", "password": PASSWORD + "x"})
        assert r.status_code == 303 and r.headers["location"] == "/login?done=registered"
    # The real owner gets a "set a new password" mail instead; the name is unchanged.
    assert "/reset/" in outbox[-1].get_content()
    assert query("SELECT name FROM users")[0]["name"] == "Anna Müller"


def test_login_lockout(client, outbox):
    register(client, outbox)
    with Client() as c:
        for _ in range(5):
            assert form(c, "/login", {"email": "a.mueller@bih-charite.de", "password": "wrong"}).status_code == 400
        r = form(c, "/login", {"email": "a.mueller@bih-charite.de", "password": PASSWORD})
        assert r.status_code == 429


def test_totp(client, outbox):
    register(client, outbox)
    form(client, "/account/totp/start", {})
    secret = query("SELECT totp_secret FROM users")[0]["totp_secret"]
    assert form(client, "/account/totp/enable", {"code": "000000"}).status_code == 200   # wrong code: page with error
    code = auth.totp_at(secret, int(time.time() // 30))
    assert form(client, "/account/totp/enable", {"code": code}).status_code == 303
    with Client() as c:
        r = form(c, "/login", {"email": "a.mueller@bih-charite.de", "password": PASSWORD})
        assert r.headers["location"].startswith("/login/totp")
        assert c.get("/account", follow_redirects=False).status_code == 303   # not signed in yet
        assert form(c, "/login/totp", {"code": code}).status_code == 400       # same step can't be reused
        nxt = auth.totp_at(secret, int(time.time() // 30) + 1)
        assert form(c, "/login/totp", {"code": nxt}).status_code == 303
        assert c.get("/account").status_code == 200


def test_password_reset_ends_sessions(client, outbox):
    register(client, outbox)
    with Client() as c:
        form(c, "/forgot", {"email": "a.mueller@bih-charite.de"})
        token = link_from(outbox[-1], r"/reset/([A-Za-z0-9_-]+)")
        r = form(c, f"/reset/{token}", {"password": "neues-langes-passwort-7", "password2": "neues-langes-passwort-7"})
        assert r.status_code == 303
    assert client.get("/account", follow_redirects=False).status_code == 303   # old session is gone
    assert form(client, "/login", {"email": "a.mueller@bih-charite.de", "password": "neues-langes-passwort-7"}).status_code == 303


def test_signed_in_user_mails_personal_links(client, outbox):
    register(client, outbox)
    outbox.clear()
    recipients = ["k.schmidt@charite.de", "privat@example.org"]
    links = [create_link({"v": 1, "s": "shared-pw", "m": "für das Mikroskop"}) for _ in recipients]
    body = {
        "links": [dict(lk["body"], recipient=r, k1=lk["k1"]) for lk, r in zip(links, recipients, strict=True)],
        "hours": 72, "max_views": 1, "mode": "personal", "label": "lab-mikroskop", "kind": "password",
        "notify_open": True, "notify_expire": True,
    }
    r = client.api("/api/secrets", body)
    assert r.status_code == 200, r.text
    assert r.json()["mailed"] == 2
    assert [m["To"] for m in outbox] == recipients
    mail = outbox[0]
    assert "Anna Müller via BIH Secrets" in str(mail["From"]) and mail["Reply-To"] == "a.mueller@bih-charite.de"
    assert "shared-pw" not in mail.get_content()                   # never the secret
    url = link_from(mail, r"(https://testserver/s/\S+)")
    link_id, k1 = url.rsplit("/", 1)[1].split("#")
    assert k1 == links[0]["k1"]
    # The k1 isn't stored anywhere.
    assert not query("SELECT 1 FROM links WHERE CAST(ciphertext AS TEXT) LIKE ?", f"%{k1}%")

    outbox.clear()
    with Client(visitor="80.1.2.3") as recipient:
        info = recipient.api(f"/api/s/{link_id}/info", {"probe": probe(k1)}).json()
        assert info["sender"] == {"name": "Anna Müller", "email": "a.mueller@bih-charite.de"}
        res = recipient.api(f"/api/s/{link_id}/reveal", {"probe": probe(k1), "auth": link_auth(k1), "zone": "external"}).json()
        assert decrypt(k1, res["ciphertext"], res["iv"])["m"] == "für das Mikroskop"
    # The creator is notified.
    assert outbox and outbox[0]["To"] == "a.mueller@bih-charite.de" and "opened" in str(outbox[0]["Subject"])


def test_server_refuses_to_mail_a_key_that_does_not_match(client, outbox):
    register(client, outbox)
    outbox.clear()
    lk, other = create_link({"v": 1, "s": "x"}), create_link({"v": 1, "s": "y"})
    body = {"links": [dict(lk["body"], recipient="x@charite.de", k1=other["k1"])], "hours": 1, "max_views": 1}
    assert client.api("/api/secrets", body).status_code == 400
    assert not outbox


def test_shared_link_to_several_recipients(client, outbox):
    register(client, outbox)
    outbox.clear()
    lk = create_link({"v": 1, "s": "wifi"})
    body = {"links": [lk["body"]], "hours": 24, "max_views": 3, "mode": "shared",
            "shared_recipients": ["a@charite.de", "b@charite.de"], "shared_k1": lk["k1"]}
    r = client.api("/api/secrets", body)
    assert r.status_code == 200 and r.json()["mailed"] == 2
    assert all(lk["id"] in m.get_content() for m in outbox)
    assert query("SELECT max_views FROM links")[0]["max_views"] == 3


def test_user_limits(client, outbox):
    register(client, outbox)
    lk = create_link({"v": 1, "s": "x"})
    assert client.api("/api/secrets", {"links": [lk["body"]], "hours": 24 * 31, "max_views": 1}).status_code == 400
    assert client.api("/api/secrets", {"links": [lk["body"]], "hours": 24, "max_views": 51}).status_code == 400
