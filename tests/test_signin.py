"""Sign-in through the station's login service, the service grant, sessions, sign-out, account page, and mailing links."""
import re
import time
import urllib.parse

import pytest

from nxsecrets import oidc
from client_crypto import auth as link_auth
from client_crypto import create_link, decrypt, probe
from conftest import Client, query, sign_in


def form(client, path, data):
    return client.post(path, data={**data, "csrf": client.csrf()}, follow_redirects=False)


def link_from(mail, pattern):
    return re.search(pattern, mail.get_content()).group(1)


def test_sign_in_round_trip(client, provider):
    assert client.get("/account", follow_redirects=False).headers["location"] == "/login?next=/account"
    r = client.get("/login?next=/links", follow_redirects=False)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))
    assert len(q["state"]) >= 24 and len(q["nonce"]) >= 24 and len(q["code_challenge"]) == 43
    provider.next_claims = {"sub": "s-1", "email": "Anna@Example.org", "name": "  Anna   Müller ", "nx_services": ["secrets"]}
    back = provider.authorize(r.headers["location"])
    r = client.get("/auth/callback", params=back, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/links"
    assert provider.token_requests[0]["redirect_uri"] == "https://testserver/auth/callback"
    assert client.get("/account").status_code == 200
    user = query("SELECT sub, email, name, is_admin FROM users")[0]
    assert tuple(user) == ("s-1", "anna@example.org", "Anna Müller", 0)
    # The sign-in can't be replayed: the pending login and the code are both used up.
    assert client.get("/auth/callback", params=back).status_code == 400


def test_without_the_grant_no_access(client, provider):
    r = sign_in(client, provider, services=["mail", "news"])
    assert r.status_code == 403 and "have access to Secrets" in r.text
    assert not query("SELECT 1 FROM users")
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_callback_needs_the_browser_that_started(client, provider):
    provider.next_claims = {"sub": "s", "email": "a@example.org", "nx_services": ["secrets"]}
    r = client.get("/login", follow_redirects=False)
    back = provider.authorize(r.headers["location"])
    with Client() as attacker:   # login CSRF: someone else's callback URL in a fresh browser
        assert attacker.get("/auth/callback", params=back).status_code == 400
    assert client.get("/auth/callback", params={**back, "state": "x" * 32}).status_code == 400
    assert not query("SELECT 1 FROM users")


@pytest.mark.parametrize("bad", [
    {"iss": "https://evil.test/"}, {"aud": ["other"]}, {"aud": ["secrets", "other"]}, {"exp": int(time.time()) - 3600},
    {"nonce": "replayed"}, {"email_verified": False}, {"sub": ""},
])
def test_claims_are_checked(client, provider, bad):
    provider.overrides = bad
    r = sign_in(client, provider)
    assert r.status_code == 400 and "work" in r.text
    assert not query("SELECT 1 FROM users")


def test_cancelled_at_the_login_service(client, provider):
    r = client.get("/login", follow_redirects=False)
    state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))["state"]
    r = client.get("/auth/callback", params={"state": state, "error": "access_denied"}, follow_redirects=False)
    assert r.headers["location"] == "/?done=sign_in_cancelled"
    assert "__Host-secrets_sso_tried" in client.cookies     # no silent check right after saying no


def test_login_service_unreachable(client, monkeypatch):
    def down(*a, **kw):
        raise oidc.SignInError("connection refused")
    monkeypatch.setattr(oidc, "_get_json", down)
    r = client.get("/login")
    assert r.status_code == 503 and "be reached" in r.text


def test_account_follows_the_subject_and_the_admin_grant(client, provider):
    sign_in(client, provider, email="old@example.org", sub="s-7")
    with Client() as c:
        sign_in(c, provider, email="new@example.org", name="New Name", services=["secrets", "secrets-admin"], sub="s-7")
        assert c.get("/admin").status_code == 200
    assert [tuple(r) for r in query("SELECT email, name, is_admin FROM users")] == [("new@example.org", "New Name", 1)]
    with Client() as c:   # grant withdrawn: no longer an admin at the next sign-in
        sign_in(c, provider, email="new@example.org", services=["secrets"], sub="s-7")
        assert c.get("/admin").status_code == 403


def test_disabled_account_cannot_sign_in(client, provider):
    sign_in(client, provider)
    from nxsecrets import cli
    assert cli.main(["disable", "anna@example.org"]) == 0
    assert client.get("/account", follow_redirects=False).status_code == 303   # session ended
    with Client() as c:
        assert sign_in(c, provider).status_code == 403


def test_sign_out_ends_the_session_and_the_login_service_session(anna):
    r = form(anna, "/logout", {})
    location = r.headers["location"]
    assert location.startswith("https://login.test/oauth2/sessions/logout?")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))
    assert q["post_logout_redirect_uri"] == "https://testserver/" and q["id_token_hint"].count(".") == 2
    assert anna.get("/account", follow_redirects=False).status_code == 303
    assert not query("SELECT 1 FROM sessions")


def test_delete_my_data(anna, outbox):
    lk = create_link({"v": 1, "s": "x"})
    anna.api("/api/secrets", {"links": [lk["body"]], "hours": 1, "max_views": 1})
    assert form(anna, "/account/delete", {"confirm": "yes"}).headers["location"] == "/?done=deleted"
    for table in ("users", "sessions", "shares", "links", "events"):
        assert not query(f"SELECT 1 FROM {table}"), table  # noqa: S608


def test_signed_in_user_mails_personal_links(anna, outbox):
    recipients = ["k.schmidt@example.net", "privat@example.org"]
    links = [create_link({"v": 1, "s": "shared-pw", "m": "für das Mikroskop"}) for _ in recipients]
    body = {
        "links": [dict(lk["body"], recipient=r, k1=lk["k1"]) for lk, r in zip(links, recipients, strict=True)],
        "hours": 72, "max_views": 1, "mode": "personal", "label": "lab-mikroskop", "kind": "password",
        "notify_open": True, "notify_expire": True,
    }
    r = anna.api("/api/secrets", body)
    assert r.status_code == 200, r.text
    assert r.json()["mailed"] == 2
    assert [m["To"] for m in outbox] == recipients
    mail = outbox[0]
    assert "Anna Müller via NETWORK XXIII Secrets" in str(mail["From"]) and mail["Reply-To"] == "anna@example.org"
    assert "secrets-noreply@networkxxiii.de" in str(mail["From"])
    assert "shared-pw" not in mail.get_content()                   # never the secret
    url = link_from(mail, r"(https://testserver/s/\S+)")
    link_id, k1 = url.rsplit("/", 1)[1].split("#")
    assert k1 == links[0]["k1"]
    assert not query("SELECT 1 FROM links WHERE CAST(ciphertext AS TEXT) LIKE ?", f"%{k1}%")   # the key isn't stored

    outbox.clear()
    with Client(visitor="198.51.100.4") as recipient:
        info = recipient.api(f"/api/s/{link_id}/info", {"probe": probe(k1)}).json()
        assert info["sender"] == {"name": "Anna Müller", "email": "anna@example.org"}
        res = recipient.api(f"/api/s/{link_id}/reveal", {"probe": probe(k1), "auth": link_auth(k1)}).json()
        assert decrypt(k1, res["ciphertext"], res["iv"])["m"] == "für das Mikroskop"
    assert outbox and outbox[0]["To"] == "anna@example.org" and "opened" in str(outbox[0]["Subject"])


def test_server_refuses_to_mail_a_key_that_does_not_match(anna, outbox):
    lk, other = create_link({"v": 1, "s": "x"}), create_link({"v": 1, "s": "y"})
    body = {"links": [dict(lk["body"], recipient="x@example.net", k1=other["k1"])], "hours": 1, "max_views": 1}
    assert anna.api("/api/secrets", body).status_code == 400
    assert not outbox


def test_shared_link_to_several_recipients(anna, outbox):
    lk = create_link({"v": 1, "s": "wifi"})
    body = {"links": [lk["body"]], "hours": 24, "max_views": 3, "mode": "shared",
            "shared_recipients": ["a@example.net", "b@example.net"], "shared_k1": lk["k1"]}
    r = anna.api("/api/secrets", body)
    assert r.status_code == 200 and r.json()["mailed"] == 2
    assert all(lk["id"] in m.get_content() for m in outbox)
    assert query("SELECT max_views FROM links")[0]["max_views"] == 3


def test_user_limits(anna):
    lk = create_link({"v": 1, "s": "x"})
    assert anna.api("/api/secrets", {"links": [lk["body"]], "hours": 24 * 31, "max_views": 1}).status_code == 400
    assert anna.api("/api/secrets", {"links": [lk["body"]], "hours": 24, "max_views": 51}).status_code == 400
    too_big = dict(lk["body"], ciphertext="A" * 30000)
    assert anna.api("/api/secrets", {"links": [too_big], "hours": 24, "max_views": 1}).status_code == 422
    bad_iter = dict(lk["body"], salt="A" * 22, kdf_iter=1000)
    assert anna.api("/api/secrets", {"links": [bad_iter], "hours": 24, "max_views": 1}).status_code == 422


def test_hourly_recipient_limit(anna, outbox):
    def send(n):
        links = [create_link({"v": 1, "s": "x"}) for _ in range(n)]
        body = {"links": [dict(lk["body"], recipient=f"r{i}@example.net", k1=lk["k1"]) for i, lk in enumerate(links)],
                "hours": 1, "max_views": 1, "mode": "personal"}
        return anna.api("/api/secrets", body)
    assert send(50).status_code == 200
    assert send(1).status_code == 429
