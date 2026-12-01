"""Admin area: access via the secrets-admin grant, abuse switch, account actions, audit export."""
from client_crypto import auth, create_link, probe
from conftest import Client, query, sign_in
from test_links import make_link
from test_signin import form

ADMIN = ("secrets", "secrets-admin")


def test_admin_needs_the_grant(client, provider):
    assert client.get("/admin").status_code == 403
    sign_in(client, provider)
    assert client.get("/admin").status_code == 403
    with Client() as admin:
        sign_in(admin, provider, email="root@example.org", services=ADMIN)
        r = admin.get("/admin")
        assert r.status_code == 200 and "anna@example.org" in r.text and "root@example.org" in r.text


def test_abuse_switch_disables_link_by_url(anna, provider):
    link = make_link(anna)
    with Client() as admin:
        sign_in(admin, provider, email="root@example.org", services=ADMIN)
        r = form(admin, "/admin/disable-link", {"link": f"https://secrets.networkxxiii.de/s/{link['id']}#{link['k1']}"})
        assert r.status_code == 200 and "anna@example.org" in r.text
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("revoked", None)
    gone = anna.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"])})
    assert gone.status_code == 410
    assert query("SELECT action FROM audit WHERE action = 'disable_link'")


def test_disable_account_and_audit_csv(client, provider):
    sign_in(client, provider, email="root@example.org", services=ADMIN)
    with Client() as bea:
        sign_in(bea, provider, email="bea@example.org", name="=HYPERLINK(1)")
        uid = query("SELECT id FROM users WHERE email = 'bea@example.org'")[0][0]
        assert form(client, f"/admin/users/{uid}", {"action": "disable"}).status_code == 303
        assert bea.get("/account", follow_redirects=False).status_code == 303     # signed out
        assert sign_in(bea, provider, email="bea@example.org").status_code == 403
    own = query("SELECT id FROM users WHERE email = 'root@example.org'")[0][0]
    assert "msg=not_yourself" in form(client, f"/admin/users/{own}", {"action": "disable"}).headers["location"]
    assert form(client, f"/admin/users/{uid}", {"action": "make_admin"}).headers["location"] == "/admin"   # not a thing any more
    csv_text = client.get("/admin/audit.csv").text
    assert "disable" in csv_text and "bea@example.org" in csv_text


def test_link_created_by_account_shows_creator(client, provider):
    sign_in(client, provider, email="root@example.org", services=ADMIN)
    lk = create_link({"v": 1, "s": "x"})
    client.api("/api/secrets", {"links": [lk["body"]], "hours": 1, "max_views": 1})
    r = form(client, "/admin/disable-link", {"link": lk["id"]})
    assert "root@example.org" in r.text
